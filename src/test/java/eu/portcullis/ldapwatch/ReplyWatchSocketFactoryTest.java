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

    @BeforeEach
    void shortDeadline() {
        savedDeadline = ReplyWatchSocketFactory.deadlineMillis;
        ReplyWatchSocketFactory.deadlineMillis = 500;
    }

    @AfterEach
    void restore() {
        ReplyWatchSocketFactory.deadlineMillis = savedDeadline;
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

        SilentServer(boolean echo) throws IOException {
            this(echo, false, false);
        }

        SilentServer(boolean echo, boolean ldap, boolean answer) throws IOException {
            Thread t = new Thread(() -> {
                while (!ss.isClosed()) {
                    try {
                        Socket c = ss.accept();
                        accepted.incrementAndGet();
                        Thread r = new Thread(() -> {
                            try (c; InputStream in = c.getInputStream(); OutputStream out = c.getOutputStream()) {
                                byte[] b = new byte[4096];
                                int n;
                                boolean bound = false;
                                while ((n = in.read(b)) > 0) {
                                    if (ldap && n > 5 && b[0] == 0x30 && (b[1] & 0x80) == 0 && b[2] == 0x02 && b[3] == 0x01) {
                                        // LDAPMessage { messageID, BindResponse / SearchResultDone { success, "", "" } }
                                        int op = b[5] & 0xff;
                                        if (op == 0x60 || (op == 0x63 && answer && bound)) {
                                            out.write(new byte[] {0x30, 0x0c, 0x02, 0x01, b[4], (byte) (op == 0x60 ? 0x61 : 0x65),
                                                0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00});
                                            out.flush();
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

    @Test
    void jndiNamesItForEveryConnection() throws IOException {
        Properties p = new Properties();
        try (InputStream in = ReplyWatchSocketFactory.class.getResourceAsStream("/jndi.properties")) {
            p.load(in);
        }
        assertEquals(ReplyWatchSocketFactory.class.getName(), p.getProperty("java.naming.ldap.factory.socket"));
    }
}
