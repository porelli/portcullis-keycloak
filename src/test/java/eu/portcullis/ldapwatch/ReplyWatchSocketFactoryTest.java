package eu.portcullis.ldapwatch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Hashtable;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;
import javax.naming.Context;
import javax.naming.NamingException;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.net.SocketFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * HA follow-ups 4, item 2 (VM run 47544097788): a pooled LDAP connection
 * whose server went away without a reset is closed after the reply
 * deadline, so JNDI's pool drops it and the next lookup connects again;
 * live and idle connections are left alone.
 */
class ReplyWatchSocketFactoryTest {
    private long savedDeadline;
    private java.util.Set<String> savedEndpoints;

    @BeforeEach
    void shortDeadline() {
        savedDeadline = ReplyWatchSocketFactory.deadlineMillis;
        savedEndpoints = ReplyWatchSocketFactory.plainEndpoints;
        ReplyWatchSocketFactory.deadlineMillis = 500;
    }

    @AfterEach
    void restore() {
        ReplyWatchSocketFactory.deadlineMillis = savedDeadline;
        ReplyWatchSocketFactory.plainEndpoints = savedEndpoints;
    }

    /** The test servers stand for Portcullis's LLDAP (the plain endpoints). */
    private static void portcullisLdap(SilentServer... srv) {
        StringBuilder b = new StringBuilder();
        for (SilentServer x : srv) {
            b.append("127.0.0.1:").append(x.port()).append(',');
        }
        ReplyWatchSocketFactory.plainEndpoints = ReplyWatchSocketFactory.endpoints(b.toString());
    }

    /**
     * A server that accepts, answers the first request of a connection with
     * a successful BindResponse (JNDI's anonymous bind) when ldap is set,
     * and then never answers again (a vanished peer); echo answers every
     * byte instead.
     */
    static final class SilentServer implements AutoCloseable {
        final ServerSocket ss = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final AtomicInteger accepted = new AtomicInteger();
        final AtomicInteger probes = new AtomicInteger();
        /** Connections made so far stop answering (their peer gone); new ones answer. */
        final java.util.List<java.util.concurrent.atomic.AtomicBoolean> frozen = new java.util.concurrent.CopyOnWriteArrayList<>();

        SilentServer(boolean echo) throws IOException {
            this(echo, false, false);
        }

        SilentServer(boolean echo, boolean ldap, boolean answer) throws IOException {
            Thread t = new Thread(() -> {
                while (!ss.isClosed()) {
                    try {
                        Socket c = ss.accept();
                        accepted.incrementAndGet();
                        java.util.concurrent.atomic.AtomicBoolean ice = new java.util.concurrent.atomic.AtomicBoolean();
                        frozen.add(ice);
                        Thread r = new Thread(() -> {
                            try (c; InputStream in = c.getInputStream(); OutputStream out = c.getOutputStream()) {
                                byte[] b = new byte[4096];
                                int n;
                                boolean bound = false;
                                while ((n = in.read(b)) > 0) {
                                    if (ice.get()) {
                                        continue;
                                    }
                                    // LDAPMessage { messageID (1-4 bytes), op }: answer a bind, and
                                    // (answer set, once bound) a search with SearchResultDone.
                                    if (ldap && n > 5 && b[0] == 0x30 && (b[1] & 0x80) == 0 && b[2] == 0x02 && b[3] >= 1 && b[3] <= 4) {
                                        int idLen = b[3];
                                        int op = b[4 + idLen] & 0xff;
                                        if (idLen == 4 && b[4] == 0x7f) {
                                            probes.incrementAndGet();
                                        }
                                        if (op == 0x60 || (op == 0x63 && answer && bound)) {
                                            OutputStream o = out;
                                            o.write(new byte[] {0x30, (byte) (9 + 2 + idLen), 0x02, (byte) idLen});
                                            o.write(b, 4, idLen);
                                            o.write(new byte[] {(byte) (op == 0x60 ? 0x61 : 0x65), 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00});
                                            o.flush();
                                            bound = true;
                                        }
                                    } else if (echo) {
                                        out.write(b, 0, n);
                                    }
                                }
                            } catch (IOException ignored) {
                                // the client closed it
                            }
                        });
                        r.setDaemon(true);
                        r.start();
                    } catch (IOException e) {
                        return;
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        void freezeAll() {
            for (java.util.concurrent.atomic.AtomicBoolean f : frozen) {
                f.set(true);
            }
        }

        int port() {
            return ss.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            ss.close();
        }
    }

    private static Hashtable<String, Object> env(int port, String factory) {
        Hashtable<String, Object> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY, "com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, "ldap://127.0.0.1:" + port);
        env.put(Context.SECURITY_AUTHENTICATION, "none");
        env.put("com.sun.jndi.ldap.connect.pool", "true");
        env.put("com.sun.jndi.ldap.connect.timeout", "2000");
        env.put("com.sun.jndi.ldap.read.timeout", "300");
        env.put("java.naming.ldap.factory.socket", factory);
        return env;
    }

    /** One lookup that times out (no reply), its context closed (pooled). */
    private static void timedOutLookup(Hashtable<String, Object> env) throws NamingException {
        InitialDirContext ctx = new InitialDirContext(env);
        try {
            assertThrows(NamingException.class, () -> ctx.search("ou=people,dc=x", "(uid=a)", new SearchControls()));
        } finally {
            ctx.close();
        }
    }

    private static int pooledAfterTimeout(String factory) throws Exception {
        try (SilentServer srv = new SilentServer(false, true, false)) {
            portcullisLdap(srv);
            Hashtable<String, Object> env = env(srv.port(), factory);
            timedOutLookup(env);
            Thread.sleep(1500); // past the deadline (500 ms) and a scan
            timedOutLookup(env);
            return srv.accepted.get();
        }
    }

    @Test
    void deadConnectionLeavesThePool() throws Exception {
        assertEquals(2, pooledAfterTimeout(ReplyWatchSocketFactory.class.getName()),
                "the connection that got no reply was reused: the next lookup must connect again");
    }

    @Test
    void withoutItJndiReusesTheDeadConnection() throws Exception {
        // The defect this works around (if the JDK fixes it, this fails:
        // the factory may then go).
        assertEquals(1, pooledAfterTimeout(PlainSocketFactory.class.getName()));
    }

    @Test
    void poolingStaysOn() throws Exception {
        // Live lookups through the factory share one pooled connection.
        try (SilentServer srv = new SilentServer(false, true, true)) {
            portcullisLdap(srv);
            Hashtable<String, Object> env = env(srv.port(), ReplyWatchSocketFactory.class.getName());
            for (int i = 0; i < 3; i++) {
                InitialDirContext ctx = new InitialDirContext(env);
                try {
                    ctx.search("ou=people,dc=x", "(uid=a)", new SearchControls()).close();
                } finally {
                    ctx.close();
                }
                Thread.sleep(700); // past the deadline: an answered connection stays
            }
            assertEquals(1, srv.accepted.get(), "JNDI didn't pool the factory's connections");
        }
    }

    @Test
    void liveAndIdleConnectionsAreLeftAlone() throws Exception {
        try (SilentServer echo = new SilentServer(true); SilentServer silent = new SilentServer(false)) {
            portcullisLdap(echo, silent);
            Socket live = ReplyWatchSocketFactory.getDefault().createSocket("127.0.0.1", echo.port());
            Socket idle = ReplyWatchSocketFactory.getDefault().createSocket("127.0.0.1", silent.port());
            Socket dead = ReplyWatchSocketFactory.getDefault().createSocket("127.0.0.1", silent.port());
            for (int i = 0; i < 8; i++) {
                live.getOutputStream().write(1);
                assertEquals(1, live.getInputStream().read());
                Thread.sleep(200);
            }
            dead.getOutputStream().write(new byte[] {0x30, 0x00});
            Thread.sleep(1200);
            assertFalse(live.isClosed(), "a connection that answers was closed");
            assertFalse(idle.isClosed(), "an idle connection was closed");
            assertTrue(dead.isClosed(), "a connection without a reply past the deadline is still open");
            assertFalse(ReplyWatchSocketFactory.LIVE.contains(dead), "a closed connection is still watched");
            live.close();
            idle.close();
        }
    }

    /** A server that records the first byte each connection sends. */
    static final class FirstByte implements AutoCloseable {
        final ServerSocket ss = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        final java.util.concurrent.LinkedBlockingQueue<Integer> first = new java.util.concurrent.LinkedBlockingQueue<>();

        FirstByte() throws IOException {
            Thread t = new Thread(() -> {
                while (!ss.isClosed()) {
                    try (Socket c = ss.accept()) {
                        first.add(c.getInputStream().read());
                    } catch (IOException e) {
                        return;
                    }
                }
            });
            t.setDaemon(true);
            t.start();
        }

        int port() {
            return ss.getLocalPort();
        }

        @Override
        public void close() throws IOException {
            ss.close();
        }
    }

    // Security review: any endpoint but Portcullis's LLDAP keeps TLS (an
    // ldaps federation without Keycloak's truststore factory must never go
    // plain), with LDAPS endpoint identification; only the listed endpoint
    // is plain.
    @Test
    void otherEndpointsGetTlsWithHostCheck() throws Exception {
        try (FirstByte srv = new FirstByte()) {
            Socket s = ReplyWatchSocketFactory.getDefault().createSocket("127.0.0.1", srv.port());
            try {
                assertTrue(s instanceof javax.net.ssl.SSLSocket, "a plain socket for an endpoint that isn't Portcullis's LLDAP");
                assertEquals("LDAPS", ((javax.net.ssl.SSLSocket) s).getSSLParameters().getEndpointIdentificationAlgorithm());
                assertFalse(s instanceof ReplyWatchSocketFactory.WatchedSocket);
                Thread hs = new Thread(() -> {
                    try {
                        ((javax.net.ssl.SSLSocket) s).startHandshake();
                    } catch (IOException ignored) {
                        // the server speaks no TLS
                    }
                });
                hs.setDaemon(true);
                hs.start();
                assertEquals(0x16, srv.first.poll(5, java.util.concurrent.TimeUnit.SECONDS), "no TLS ClientHello first");
            } finally {
                s.close();
            }
            Socket byAddr = ReplyWatchSocketFactory.getDefault().createSocket(InetAddress.getLoopbackAddress(), srv.port());
            assertTrue(byAddr instanceof javax.net.ssl.SSLSocket, "by address: plain");
            byAddr.close();
        }
    }

    @Test
    void ldapsThroughJndiKeepsTls() throws Exception {
        // ldaps:// with this factory named (jndi.properties) and no other:
        // the first bytes on the wire are a TLS handshake, never LDAP's.
        try (FirstByte srv = new FirstByte()) {
            Hashtable<String, Object> env = env(srv.port(), ReplyWatchSocketFactory.class.getName());
            env.put(Context.PROVIDER_URL, "ldaps://127.0.0.1:" + srv.port());
            env.put(Context.SECURITY_AUTHENTICATION, "simple");
            env.put(Context.SECURITY_PRINCIPAL, "uid=admin,ou=people,dc=x");
            env.put(Context.SECURITY_CREDENTIALS, "not-sent-in-clear");
            assertThrows(NamingException.class, () -> new InitialDirContext(env));
            assertEquals(0x16, srv.first.poll(5, java.util.concurrent.TimeUnit.SECONDS), "ldaps went out without TLS");
        }
    }

    private static void lookup(Hashtable<String, Object> env) throws NamingException {
        InitialDirContext ctx = new InitialDirContext(env);
        try {
            ctx.search("ou=people,dc=x", "(uid=a)", new SearchControls()).close();
        } finally {
            ctx.close();
        }
    }

    @Test
    void idleProbeDropsADeadPooledConnectionBeforeUse() throws Exception {
        long savedIdle = ReplyWatchSocketFactory.probeIdleMillis, savedProbe = ReplyWatchSocketFactory.probeDeadlineMillis;
        ReplyWatchSocketFactory.probeIdleMillis = 300;
        ReplyWatchSocketFactory.probeDeadlineMillis = 300;
        ReplyWatchSocketFactory.deadlineMillis = 5000;
        try (SilentServer srv = new SilentServer(false, true, true)) {
            portcullisLdap(srv);
            Hashtable<String, Object> env = env(srv.port(), ReplyWatchSocketFactory.class.getName());
            env.put("com.sun.jndi.ldap.read.timeout", "2000");
            lookup(env);
            Thread.sleep(1200); // idle: probed and answered, kept
            assertTrue(srv.probes.get() >= 1, "an idle connection was never probed");
            lookup(env);
            assertEquals(1, srv.accepted.get(), "a connection that answers its probes was dropped");
            srv.freezeAll(); // the peer is gone
            Thread.sleep(1500); // probed, no answer: closed
            lookup(env); // a new connection: no failure
            assertEquals(2, srv.accepted.get());
        } finally {
            ReplyWatchSocketFactory.probeIdleMillis = savedIdle;
            ReplyWatchSocketFactory.probeDeadlineMillis = savedProbe;
        }
    }

    @Test
    void connectRetriedWithinTheBudget() throws Exception {
        // A dead endpoint: every attempt fails; several within the budget,
        // then the failure.
        int savedConnect = ReplyWatchSocketFactory.connectMillis, savedAttempt = ReplyWatchSocketFactory.attemptMillis;
        try {
            ReplyWatchSocketFactory.connectMillis = 1500;
            ReplyWatchSocketFactory.attemptMillis = 300;
            ServerSocket closed = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
            int port = closed.getLocalPort();
            closed.close(); // refused from now on
            ReplyWatchSocketFactory.plainEndpoints = ReplyWatchSocketFactory.endpoints("127.0.0.1:" + port);
            long a0 = ReplyWatchSocketFactory.ATTEMPTS.get();
            long t0 = System.nanoTime();
            assertThrows(IOException.class, () -> ReplyWatchSocketFactory.getDefault().createSocket("127.0.0.1", port));
            long ms = (System.nanoTime() - t0) / 1_000_000;
            long n = ReplyWatchSocketFactory.ATTEMPTS.get() - a0;
            assertTrue(n >= 3, "attempts: " + n);
            assertTrue(ms >= 1200 && ms < 3000, "gave up after " + ms + " ms (want about the budget)");
            // A live one: the first attempt.
            try (SilentServer live = new SilentServer(false)) {
                portcullisLdap(live);
                long a1 = ReplyWatchSocketFactory.ATTEMPTS.get();
                ReplyWatchSocketFactory.getDefault().createSocket("127.0.0.1", live.port()).close();
                assertEquals(1, ReplyWatchSocketFactory.ATTEMPTS.get() - a1);
            }
        } finally {
            ReplyWatchSocketFactory.connectMillis = savedConnect;
            ReplyWatchSocketFactory.attemptMillis = savedAttempt;
        }
    }

    @Test
    void onlyThePortcullisEndpointIsPlain() throws Exception {
        assertEquals(java.util.Set.of("lldap:3890"), ReplyWatchSocketFactory.endpoints("lldap:3890"));
        ReplyWatchSocketFactory.plainEndpoints = ReplyWatchSocketFactory.endpoints("lldap:3890");
        assertTrue(ReplyWatchSocketFactory.plain("lldap", 3890));
        assertTrue(ReplyWatchSocketFactory.plain("LLDAP", 3890));
        assertFalse(ReplyWatchSocketFactory.plain("lldap", 6360));
        assertFalse(ReplyWatchSocketFactory.plain("ldap.example.org", 3890));
        assertFalse(ReplyWatchSocketFactory.plain(null, 3890));
        assertThrows(java.net.SocketException.class, () -> ReplyWatchSocketFactory.getDefault().createSocket(),
                "an unconnected socket decides nothing: refused, JNDI asks for a connected one");
    }

    @Test
    void jndiNamesItForEveryConnection() throws IOException {
        Properties p = new Properties();
        try (InputStream in = ReplyWatchSocketFactory.class.getResourceAsStream("/jndi.properties")) {
            p.load(in);
        }
        assertEquals(ReplyWatchSocketFactory.class.getName(), p.getProperty("java.naming.ldap.factory.socket"));
    }
}
