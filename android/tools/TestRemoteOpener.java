package com.example.esp32opener;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * PC end-to-end test (NOT shipped in the APK).
 * FakeGate = pure-Java stand-in for the ESP32 firmware (same protocol), talking through the real broker.
 * Runs the real RemoteOpener against it: right key, wrong key, replay, no device.
 */
public class TestRemoteOpener {

    static final String HOST = RemoteOpener.HOST;
    static final int PORT = RemoteOpener.PORT;

    static void log(String s) { System.out.println(String.format("[%6.2fs] %s", (System.nanoTime() - T0) / 1e9, s)); }
    static final long T0 = System.nanoTime();

    /** Same logic as the ESP32 sketch: single active nonce, 30 s expiry, single use, HMAC check. */
    static class FakeGate implements Runnable {
        final String id; final byte[] key; final long nonceMs;
        final AtomicInteger opened = new AtomicInteger(), denied = new AtomicInteger(), ignored = new AtomicInteger();
        volatile RemoteOpener.Conn conn;
        volatile boolean ready, stop;
        String activeNonce; long nonceExpiry; boolean nonceValid;

        FakeGate(String id, byte[] key, long nonceMs) { this.id = id; this.key = key; this.nonceMs = nonceMs; }

        public void run() {
            String base = "gateopener/" + id + "/";
            try {
                conn = RemoteOpener.Conn.open(HOST, PORT, System.currentTimeMillis() + 600_000, "gate-" + id);
                conn.subscribe(new String[]{base + "req", base + "open"});
                Thread pinger = new Thread(() -> {
                    while (!stop) {
                        try { Thread.sleep(15000); conn.ping(); } catch (Exception e) { return; }
                    }
                });
                pinger.setDaemon(true); pinger.start();
                ready = true;
                log("[gate] connected + subscribed as gate-" + id);
                while (!stop) {
                    String[] m = conn.readPublish();
                    if (m[0].equals(base + "req")) onReq(base, m[1]);
                    else if (m[0].equals(base + "open")) onOpen(base, m[1]);
                }
            } catch (Exception e) {
                if (!stop) log("[gate] stopped: " + e);
            }
        }

        void onReq(String base, String cnonce) throws Exception {
            if (!RemoteOpener.isLowerHex(cnonce, 16)) return;
            activeNonce = RemoteOpener.randomHex(16);
            nonceValid = true;
            nonceExpiry = System.currentTimeMillis() + nonceMs;
            conn.publish(base + "chal", (cnonce + ":" + activeNonce).getBytes(StandardCharsets.UTF_8));
            log("[gate] req " + cnonce + " -> chal " + activeNonce);
        }

        void onOpen(String base, String p) throws Exception {
            if (p.length() != 97 || p.charAt(32) != ':') { ignored.incrementAndGet(); return; }
            String sn = p.substring(0, 32);
            if (!nonceValid || System.currentTimeMillis() >= nonceExpiry || !sn.equals(activeNonce)) {
                ignored.incrementAndGet();
                log("[gate] open with unknown/expired nonce " + sn + " -> ignored");
                return;
            }
            nonceValid = false;   // single use
            byte[] expect = RemoteOpener.hmacSha256(key, ("OPEN:" + sn).getBytes(StandardCharsets.UTF_8));
            byte[] got;
            try { got = RemoteOpener.fromHex(p.substring(33)); } catch (Exception e) { got = new byte[0]; }
            boolean ok = MessageDigest.isEqual(expect, got);
            if (ok) opened.incrementAndGet(); else denied.incrementAndGet();
            conn.publish(base + "ack", (sn + ":" + (ok ? "OK" : "DENIED")).getBytes(StandardCharsets.UTF_8));
            log("[gate] open " + sn + " -> " + (ok ? "OK (startPulse)" : "DENIED"));
        }

        void shutdown() { stop = true; if (conn != null) conn.close(); }
    }

    /** Eavesdropper: records 'open' messages and all acks. */
    static class Sniffer implements Runnable {
        final String id; volatile RemoteOpener.Conn conn; volatile boolean ready, stop;
        final java.util.List<String> opens = new java.util.concurrent.CopyOnWriteArrayList<>();
        final java.util.List<String> acks = new java.util.concurrent.CopyOnWriteArrayList<>();
        Sniffer(String id) { this.id = id; }
        public void run() {
            String base = "gateopener/" + id + "/";
            try {
                conn = RemoteOpener.Conn.open(HOST, PORT, System.currentTimeMillis() + 600_000, "sniff-" + RemoteOpener.randomHex(4));
                conn.subscribe(new String[]{base + "open", base + "ack"});
                ready = true;
                while (!stop) {
                    String[] m = conn.readPublish();
                    if (m[0].endsWith("/open")) opens.add(m[1]); else acks.add(m[1]);
                }
            } catch (Exception e) { if (!stop) log("[sniffer] stopped: " + e); }
        }
        void shutdown() { stop = true; if (conn != null) conn.close(); }
    }

    static int failures = 0;
    static void check(String what, boolean cond) {
        log((cond ? "PASS  " : "FAIL  ") + what);
        if (!cond) failures++;
    }

    static void waitReady(java.util.function.BooleanSupplier s) throws Exception {
        long end = System.currentTimeMillis() + 15000;
        while (!s.getAsBoolean()) { if (System.currentTimeMillis() > end) throw new RuntimeException("not ready"); Thread.sleep(50); }
    }

    public static void main(String[] a) throws Exception {
        String id = RemoteOpener.randomHex(8);
        byte[] key = RemoteOpener.fromHex(RemoteOpener.randomHex(32));
        byte[] wrongKey = RemoteOpener.fromHex(RemoteOpener.randomHex(32));
        log("broker " + HOST + ":" + PORT + ", throwaway id " + id);

        FakeGate gate = new FakeGate(id, key, 30000);
        Sniffer sniff = new Sniffer(id);
        new Thread(gate).start();
        new Thread(sniff).start();
        waitReady(() -> gate.ready && sniff.ready);

        // 1. correct key -> OK
        long t = System.currentTimeMillis();
        String r = RemoteOpener.open(HOST, PORT, id, key, 12000);
        log("RemoteOpener.open(correct key) = " + r + " in " + (System.currentTimeMillis() - t) + " ms");
        check("correct key -> OK, gate pulsed once", r.equals("OK") && gate.opened.get() == 1);
        Thread.sleep(500);
        String capturedOpen = sniff.opens.isEmpty() ? null : sniff.opens.get(sniff.opens.size() - 1);
        log("sniffer captured open message: " + capturedOpen);

        // 2. wrong key -> DENIED
        t = System.currentTimeMillis();
        r = RemoteOpener.open(HOST, PORT, id, wrongKey, 12000);
        log("RemoteOpener.open(wrong key) = " + r + " in " + (System.currentTimeMillis() - t) + " ms");
        check("wrong key -> DENIED, gate not pulsed", r.equals("DENIED") && gate.opened.get() == 1 && gate.denied.get() == 1);

        // 3a. replay the captured (valid) open message, no active nonce
        int acksBefore = sniff.acks.size();
        RemoteOpener.Conn attacker = RemoteOpener.Conn.open(HOST, PORT, System.currentTimeMillis() + 60000, "atk-" + RemoteOpener.randomHex(4));
        attacker.publish("gateopener/" + id + "/open", capturedOpen.getBytes(StandardCharsets.UTF_8));
        log("[attacker] replayed captured open message");
        Thread.sleep(4000);
        check("replay (no active nonce) -> ignored, no ack, gate not pulsed",
                gate.opened.get() == 1 && sniff.acks.size() == acksBefore);

        // 3b. attacker first triggers a fresh challenge, then replays the old open
        attacker.publish("gateopener/" + id + "/req", RemoteOpener.randomHex(8).getBytes(StandardCharsets.UTF_8));
        Thread.sleep(1500);
        attacker.publish("gateopener/" + id + "/open", capturedOpen.getBytes(StandardCharsets.UTF_8));
        log("[attacker] sent fresh req, then replayed old open message");
        Thread.sleep(4000);
        check("replay (with a fresh active nonce) -> ignored, no ack, gate not pulsed",
                gate.opened.get() == 1 && sniff.acks.size() == acksBefore);
        attacker.close();

        // 4. another correct open still works afterwards
        r = RemoteOpener.open(HOST, PORT, id, key, 12000);
        log("RemoteOpener.open(correct key, again) = " + r);
        check("second correct open -> OK", r.equals("OK") && gate.opened.get() == 2);

        // 5. no device listening -> timeout within the deadline
        gate.shutdown();
        sniff.shutdown();
        Thread.sleep(500);
        t = System.currentTimeMillis();
        r = RemoteOpener.open(HOST, PORT, id, key, 12000);
        long el = System.currentTimeMillis() - t;
        log("RemoteOpener.open(no gate) = " + r + " in " + el + " ms");
        check("no device -> TIMEOUT within ~12 s", r.equals("TIMEOUT") && el >= 11500 && el <= 13000);

        // 6. unreachable broker port -> still bounded by the deadline
        t = System.currentTimeMillis();
        r = RemoteOpener.open("10.255.255.1", PORT, id, key, 3000);
        el = System.currentTimeMillis() - t;
        log("RemoteOpener.open(blackhole host, 3 s) = " + r + " in " + el + " ms");
        check("blackhole host -> TIMEOUT within deadline", r.equals("TIMEOUT") && el <= 3500);

        log(failures == 0 ? "ALL TESTS PASSED" : failures + " TEST(S) FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
