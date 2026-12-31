package com.example.esp32opener;

import java.net.Inet4Address;
import java.net.InetAddress;

/**
 * PC test (NOT shipped in the APK) for RemoteOpener.Conn address fallback:
 * (a) IPv4-first sort, (b) refused address then real broker IPv4 connects, (c) all-refused fails fast.
 */
public class TestAddressFallback {
    static int failures = 0;

    static void check(boolean ok, String what) {
        System.out.println((ok ? "PASS " : "FAIL ") + what);
        if (!ok) failures++;
    }

    public static void main(String[] args) throws Exception {
        // (a) sort
        InetAddress v6a = InetAddress.getByName("2a01:578:13::12c5:fd2");
        InetAddress v4a = InetAddress.getByName("10.0.0.1");
        InetAddress v6b = InetAddress.getByName("::1");
        InetAddress v4b = InetAddress.getByName("10.0.0.2");
        InetAddress[] sorted = RemoteOpener.Conn.ipv4First(new InetAddress[]{v6a, v4a, v6b, v4b});
        check(sorted[0] == v4a && sorted[1] == v4b && sorted[2] == v6a && sorted[3] == v6b,
                "(a) ipv4First -> " + java.util.Arrays.toString(sorted));

        InetAddress refusing = InetAddress.getByName("127.0.0.1");   // nothing listens on 1883 here

        // (c) only refusing addresses: must fail quickly, not wait for the deadline
        long t0 = System.currentTimeMillis();
        long deadline = t0 + 20000;
        String err = null;
        try {
            RemoteOpener.Conn c = RemoteOpener.Conn.openAny(new InetAddress[]{refusing, InetAddress.getByName("::1")},
                    RemoteOpener.PORT, deadline, "test-" + RemoteOpener.randomHex(4));
            c.close();
        } catch (Exception e) { err = e.getClass().getSimpleName() + " " + e.getMessage(); }
        long dt = System.currentTimeMillis() - t0;
        check(err != null && dt < 5000, "(c) all-refused failed in " + dt + " ms: " + err);

        // (b) refusing first, then a real IPv4 of the broker
        InetAddress[] all;
        try { all = InetAddress.getAllByName(RemoteOpener.HOST); }
        catch (Exception e) {
            System.out.println("SKIP (b): cannot resolve " + RemoteOpener.HOST + " (no internet?) " + e);
            finish(); return;
        }
        InetAddress v4 = null;
        for (InetAddress a : all) if (a instanceof Inet4Address) { v4 = a; break; }
        if (v4 == null) { System.out.println("SKIP (b): no IPv4 address for broker"); finish(); return; }
        t0 = System.currentTimeMillis();
        deadline = t0 + 20000;
        RemoteOpener.Conn c = null;
        try {
            c = RemoteOpener.Conn.openAny(new InetAddress[]{refusing, v4}, RemoteOpener.PORT, deadline,
                    "test-" + RemoteOpener.randomHex(4));
            dt = System.currentTimeMillis() - t0;
            check(dt < 10000, "(b) refused 127.0.0.1 then " + v4.getHostAddress() + " connected in " + dt + " ms");
        } catch (Exception e) {
            check(false, "(b) fallback connect failed: " + e);
        } finally {
            if (c != null) c.close();
        }
        finish();
    }

    static void finish() {
        System.out.println(failures == 0 ? "ALL FALLBACK TESTS PASSED" : failures + " FALLBACK TEST(S) FAILED");
        if (failures != 0) System.exit(1);
    }
}
