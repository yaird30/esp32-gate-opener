package com.example.esp32opener;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Opens the gate over the internet: minimal MQTT 3.1.1 client + challenge/response with HMAC-SHA256.
 * Pure Java (no android.*), so it can also be tested on a PC.
 *
 * Flow: SUB chal+ack -> PUB req "<cnonce>" -> chal "<cnonce>:<snonce>"
 *       -> PUB open "<snonce>:<hmac(key, "OPEN:"+snonce)>" -> ack "<snonce>:OK|DENIED".
 */
public final class RemoteOpener {

    /** MQTT broker - must match MQTT_URI in the ESP32 sketch. */
    public static final String HOST = "broker.hivemq.com";
    public static final int PORT = 1883;

    public static final String OK = "OK";
    public static final String DENIED = "DENIED";
    public static final String TIMEOUT = "TIMEOUT";
    /** Prefix for other failures: "ERROR:<reason>". */
    public static final String ERROR = "ERROR:";

    private static final SecureRandom RNG = new SecureRandom();

    private RemoteOpener() {}

    /** Returns OK, DENIED, TIMEOUT or "ERROR:<reason>". Never takes (much) longer than timeoutMs. */
    public static String open(String host, int port, String id, byte[] key, int timeoutMs) {
        final long deadline = System.currentTimeMillis() + timeoutMs;
        Conn c = null;
        try {
            c = Conn.open(host, port, deadline, "app-" + randomHex(4));
            String base = "gateopener/" + id + "/";
            c.subscribe(new String[]{base + "chal", base + "ack"});

            String cnonce = randomHex(8);
            c.publish(base + "req", cnonce.getBytes(StandardCharsets.UTF_8));

            String snonce = null;
            while (true) {
                String[] msg = c.readPublish();          // {topic, payload}
                if (msg[0].equals(base + "chal") && snonce == null) {
                    String p = msg[1];
                    int i = p.indexOf(':');
                    if (i < 0 || !p.substring(0, i).equals(cnonce)) continue;   // not ours
                    String s = p.substring(i + 1);
                    if (!isLowerHex(s, 32)) continue;
                    snonce = s;
                    String mac = toHex(hmacSha256(key, ("OPEN:" + snonce).getBytes(StandardCharsets.UTF_8)));
                    c.publish(base + "open", (snonce + ":" + mac).getBytes(StandardCharsets.UTF_8));
                } else if (msg[0].equals(base + "ack") && snonce != null) {
                    if (msg[1].equals(snonce + ":OK")) return OK;
                    if (msg[1].equals(snonce + ":DENIED")) return DENIED;
                }
            }
        } catch (DeadlineException e) {
            return TIMEOUT;
        } catch (Exception e) {
            if (System.currentTimeMillis() >= deadline) return TIMEOUT;
            String m = e.getMessage();
            return ERROR + e.getClass().getSimpleName() + (m == null ? "" : " " + m);
        } finally {
            if (c != null) c.close();
        }
    }

    // ---------------- crypto / hex helpers ----------------

    public static byte[] hmacSha256(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    public static String randomHex(int nBytes) {
        byte[] b = new byte[nBytes];
        RNG.nextBytes(b);
        return toHex(b);
    }

    public static String toHex(byte[] b) {
        final char[] d = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int i = 0; i < b.length; i++) {
            out[2 * i] = d[(b[i] >> 4) & 0xF];
            out[2 * i + 1] = d[b[i] & 0xF];
        }
        return new String(out);
    }

    public static byte[] fromHex(String s) {
        if (s.length() % 2 != 0) throw new IllegalArgumentException("odd hex");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int h = Character.digit(s.charAt(2 * i), 16), l = Character.digit(s.charAt(2 * i + 1), 16);
            if (h < 0 || l < 0) throw new IllegalArgumentException("bad hex");
            out[i] = (byte) ((h << 4) | l);
        }
        return out;
    }

    public static boolean isLowerHex(String s, int len) {
        if (s == null || s.length() != len) return false;
        for (int i = 0; i < len; i++) {
            char ch = s.charAt(i);
            if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false;
        }
        return true;
    }

    // ---------------- minimal MQTT 3.1.1 (QoS 0 only) ----------------

    static final class DeadlineException extends IOException {
        DeadlineException() { super("deadline reached"); }
    }

    /** One MQTT connection with an overall deadline. Package-private so PC tests can reuse it. */
    static final class Conn {
        private final Socket sock;
        private final InputStream in;
        private final OutputStream out;
        private final long deadline;
        private int nextPacketId = 1;

        private Conn(Socket s, long deadline) throws IOException {
            this.sock = s;
            this.in = s.getInputStream();
            this.out = s.getOutputStream();
            this.deadline = deadline;
        }

        /** Max time for one TCP connect attempt, so a dead address doesn't eat the whole deadline. */
        static final int PER_ADDRESS_CONNECT_MS = 4000;

        static Conn open(String host, int port, long deadline, String clientId) throws Exception {
            InetAddress[] addrs = ipv4First(resolve(host, deadline));
            return openAny(addrs, port, deadline, clientId);
        }

        /**
         * Tries the addresses in order: TCP connect (at most PER_ADDRESS_CONNECT_MS each) + MQTT CONNECT.
         * Any failure except the overall deadline moves on to the next address.
         */
        static Conn openAny(InetAddress[] addrs, int port, long deadline, String clientId) throws Exception {
            if (addrs == null || addrs.length == 0) throw new IOException("no address for broker");
            Exception last = null;
            for (InetAddress addr : addrs) {
                int connectMs = Math.min(remaining(deadline), PER_ADDRESS_CONNECT_MS);
                Socket s = new Socket();
                try {
                    s.setTcpNoDelay(true);
                    s.connect(new InetSocketAddress(addr, port), connectMs);
                    Conn c = new Conn(s, deadline);
                    c.connect(clientId);
                    return c;
                } catch (DeadlineException e) {
                    try { s.close(); } catch (IOException ignored) {}
                    throw e;
                } catch (IOException e) {
                    try { s.close(); } catch (IOException ignored) {}
                    last = e;                    // refused / timed out / unreachable / bad handshake -> next
                }
            }
            if (System.currentTimeMillis() >= deadline) throw new DeadlineException();
            throw last;
        }

        /** IPv4 addresses first, then the rest; keeps the resolver's order inside each group. */
        static InetAddress[] ipv4First(InetAddress[] addrs) {
            InetAddress[] out = new InetAddress[addrs.length];
            int n = 0;
            for (InetAddress a : addrs) if (a instanceof Inet4Address) out[n++] = a;
            for (InetAddress a : addrs) if (!(a instanceof Inet4Address)) out[n++] = a;
            return out;
        }

        /** DNS lookup has no timeout of its own, so run it in a helper thread. */
        private static InetAddress[] resolve(final String host, long deadline) throws Exception {
            final InetAddress[][] res = new InetAddress[1][];
            final Exception[] err = new Exception[1];
            Thread t = new Thread(() -> {
                try { res[0] = InetAddress.getAllByName(host); } catch (Exception e) { err[0] = e; }
            }, "mqtt-dns");
            t.setDaemon(true);
            t.start();
            t.join(remaining(deadline));
            if (t.isAlive()) throw new DeadlineException();
            if (err[0] != null) throw err[0];
            if (res[0] == null || res[0].length == 0) throw new DeadlineException();
            return res[0];
        }

        private static int remaining(long deadline) throws DeadlineException {
            long r = deadline - System.currentTimeMillis();
            if (r <= 0) throw new DeadlineException();
            return (int) Math.min(r, Integer.MAX_VALUE);
        }

        private void connect(String clientId) throws IOException {
            ByteArrayOutputStream v = new ByteArrayOutputStream();
            writeString(v, "MQTT");
            v.write(4);                // protocol level 3.1.1
            v.write(0x02);             // clean session
            v.write(0); v.write(30);   // keepalive 30 s
            writeString(v, clientId);
            send(0x10, v.toByteArray());
            int[] h = readHeader();
            byte[] body = readBody(h[1]);
            if (h[0] != 0x20 || body.length != 2) throw new IOException("bad CONNACK");
            if (body[1] != 0) throw new IOException("broker refused connection (code " + body[1] + ")");
        }

        void subscribe(String[] topics) throws IOException {
            int pid = nextPacketId++;
            ByteArrayOutputStream v = new ByteArrayOutputStream();
            v.write(pid >> 8); v.write(pid & 0xFF);
            for (String t : topics) { writeString(v, t); v.write(0); }   // QoS 0
            send(0x82, v.toByteArray());
            while (true) {             // wait for SUBACK (ignore anything else meanwhile)
                int[] h = readHeader();
                byte[] body = readBody(h[1]);
                if ((h[0] & 0xF0) != 0x90) continue;
                if (body.length < 2 || (((body[0] & 0xFF) << 8) | (body[1] & 0xFF)) != pid) continue;
                for (int i = 2; i < body.length; i++)
                    if ((body[i] & 0xFF) == 0x80) throw new IOException("subscribe refused");
                return;
            }
        }

        void publish(String topic, byte[] payload) throws IOException {
            ByteArrayOutputStream v = new ByteArrayOutputStream();
            writeString(v, topic);
            v.write(payload, 0, payload.length);
            send(0x30, v.toByteArray());   // QoS 0, not retained
        }

        /** Blocks until a PUBLISH arrives (or the deadline). Returns {topic, payload as UTF-8}. */
        String[] readPublish() throws IOException {
            while (true) {
                int[] h = readHeader();
                byte[] body = readBody(h[1]);
                if ((h[0] & 0xF0) != 0x30) continue;      // PINGRESP etc.
                int qos = (h[0] >> 1) & 3;
                if (body.length < 2) throw new IOException("bad PUBLISH");
                int tlen = ((body[0] & 0xFF) << 8) | (body[1] & 0xFF);
                int pos = 2 + tlen + (qos > 0 ? 2 : 0);
                if (pos > body.length) throw new IOException("bad PUBLISH");
                String topic = new String(body, 2, tlen, StandardCharsets.UTF_8);
                String payload = new String(body, pos, body.length - pos, StandardCharsets.UTF_8);
                return new String[]{topic, payload};
            }
        }

        /** PINGREQ - only needed by long-lived connections (PC test stand-in). */
        void ping() throws IOException { send(0xC0, new byte[0]); }

        void close() {
            try { send(0xE0, new byte[0]); } catch (Exception ignored) {}   // DISCONNECT
            try { sock.close(); } catch (Exception ignored) {}
        }

        // --- wire helpers ---

        private synchronized void send(int type, byte[] body) throws IOException {
            ByteArrayOutputStream p = new ByteArrayOutputStream();
            p.write(type);
            int len = body.length;      // remaining length varint
            do {
                int b = len % 128;
                len /= 128;
                if (len > 0) b |= 0x80;
                p.write(b);
            } while (len > 0);
            p.write(body, 0, body.length);
            out.write(p.toByteArray());
            out.flush();
        }

        private static void writeString(ByteArrayOutputStream v, String s) {
            byte[] b = s.getBytes(StandardCharsets.UTF_8);
            v.write(b.length >> 8);
            v.write(b.length & 0xFF);
            v.write(b, 0, b.length);
        }

        /** Returns {first byte, remaining length}. */
        private int[] readHeader() throws IOException {
            int type = readByte();
            int len = 0, mul = 1;
            for (int i = 0; ; i++) {
                if (i == 4) throw new IOException("bad remaining length");
                int b = readByte();
                len += (b & 0x7F) * mul;
                if ((b & 0x80) == 0) break;
                mul *= 128;
            }
            if (len > 64 * 1024) throw new IOException("packet too large");
            return new int[]{type, len};
        }

        private byte[] readBody(int len) throws IOException {
            byte[] b = new byte[len];
            int off = 0;
            while (off < len) {
                sock.setSoTimeout(remaining(deadline));
                int n;
                try { n = in.read(b, off, len - off); }
                catch (SocketTimeoutException e) { throw new DeadlineException(); }
                if (n < 0) throw new IOException("connection closed");
                off += n;
            }
            return b;
        }

        private int readByte() throws IOException {
            sock.setSoTimeout(remaining(deadline));
            int b;
            try { b = in.read(); }
            catch (SocketTimeoutException e) { throw new DeadlineException(); }
            if (b < 0) throw new IOException("connection closed");
            return b;
        }
    }
}
