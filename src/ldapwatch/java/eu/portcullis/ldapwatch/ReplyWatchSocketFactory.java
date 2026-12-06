package eu.portcullis.ldapwatch;

import java.io.FilterInputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.SocketException;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import javax.net.SocketFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

/**
 * The socket factory of Keycloak's LDAP connections (contract §8.1, HA
 * follow-ups 4, item 2): a connection that got no byte back within the
 * deadline after a request was written is closed.
 *
 * <p>Why: JNDI's pool keeps a connection whose reply timed out (JDK 21
 * {@code Connection.readReply} abandons the request but leaves the socket
 * open, and the context's close releases it to the pool). When an LLDAP
 * pod's node goes away without a reset (a reboot, a power loss) the pooled
 * connection to it stays open for TCP's retransmission time (about 15 min),
 * and as the pool hands out its first idle connection, every lookup took
 * it, waited the read timeout and failed: VM run 47544097788, 42 of 60
 * sign-ins with one of the two LLDAPs gone. Closed here, the connection's
 * reader thread sees the socket closed and JNDI drops it from the pool; the
 * next lookup connects through the Service to a live pod.
 *
 * <p>Scoped to Portcullis's own federation, and never a plain socket where
 * TLS may have been meant. JNDI takes the factory from the boot jar's
 * jndi.properties for every LDAP context that names none (Keycloak 26.8.1
 * has no per-federation setting: its LDAPConfig hardcodes the context
 * factory and passes no extra environment), and it doesn't tell a factory
 * whether the URL was ldap:// or ldaps://. So only the endpoints in
 * {@code portcullis.ldap.watch.endpoints} (default {@code lldap:3890}:
 * LLDAP's plain LDAP port on the stack's own network, the federation core's
 * realm export and `keycloak configure` pin as ldap://lldap:3890) get a
 * plain, watched socket; every other endpoint gets TLS (the JVM's default
 * SSLContext, endpoint identification LDAPS — JNDI handshakes and checks
 * the host itself on an SSLSocket): fail closed, an ldaps federation keeps
 * TLS, a plain ldap:// one to another server fails rather than send its
 * bind in clear. An ldaps federation with Keycloak's truststore (its
 * default) names Keycloak's own factory and never reaches this one.
 *
 * <p>Conservative: any byte read clears the wait (a live server is never
 * cut), an idle connection is never touched. A Comparator, as JNDI
 * requires of a custom factory before it pools its connections
 * (LdapPoolManager.isPoolingAllowed): pooling stays on (contract §8.1,
 * ruling A2: off costs about 460 ms per sign-in).
 */
public final class ReplyWatchSocketFactory extends SocketFactory implements Comparator<Object> {
    /** The deadline: Keycloak's LDAP read timeout (5 s) plus one. */
    static volatile long deadlineMillis = Long.getLong("portcullis.ldap.replyDeadlineMs", 6000L);
    static volatile long scanMillis = 250L;

    /** The connect timeout of the sockets made here (Keycloak's LDAP 5 s). */
    static volatile int connectMillis = Integer.getInteger("portcullis.ldap.connectTimeoutMs", 5000);
    /** The only endpoints (host:port, lower case) that get a plain socket. */
    static volatile Set<String> plainEndpoints = endpoints(System.getProperty("portcullis.ldap.watch.endpoints", "lldap:3890"));

    static final Set<WatchedSocket> LIVE = ConcurrentHashMap.newKeySet();
    private static final ReplyWatchSocketFactory DEFAULT = new ReplyWatchSocketFactory();
    private static volatile ScheduledExecutorService watcher;

    static Set<String> endpoints(String list) {
        return Arrays.stream(list.split(",")).map(String::trim).filter(e -> !e.isEmpty())
                .map(e -> e.toLowerCase(Locale.ROOT)).collect(Collectors.toUnmodifiableSet());
    }

    static boolean plain(String host, int port) {
        return host != null && plainEndpoints.contains(host.toLowerCase(Locale.ROOT) + ":" + port);
    }

    /** JNDI's entry point (com.sun.jndi.ldap.Connection: getDefault()). */
    public static SocketFactory getDefault() {
        start();
        return DEFAULT;
    }

    private static synchronized void start() {
        if (watcher != null) {
            return;
        }
        ScheduledExecutorService s = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "portcullis-ldap-reply-watch");
            t.setDaemon(true);
            return t;
        });
        s.scheduleWithFixedDelay(ReplyWatchSocketFactory::scan, scanMillis, scanMillis, TimeUnit.MILLISECONDS);
        watcher = s;
        System.err.println("portcullis: LDAP connections without a reply in " + deadlineMillis + " ms are closed (out of the pool)");
    }

    /**
     * An idle connection (no byte either way for probeIdleMillis, a reply
     * seen before) is asked a root DSE read with a message id JNDI never
     * uses (2^31 - 1): its reader drops answers to ids it didn't send, so
     * the probe is invisible to Keycloak, and a pooled connection whose
     * server went away is closed probeDeadlineMillis later, before a lookup
     * takes it (only a lookup already on it still waits; HA follow-ups 4,
     * VM run 47611206565: one failed sign-in per Keycloak replica holding a
     * connection to the LLDAP pod of a rebooted node).
     */
    static volatile long probeIdleMillis = Long.getLong("portcullis.ldap.probeIdleMs", 5000L);
    static volatile long probeDeadlineMillis = 2000L;
    /** searchRequest { "", base, never, 0, 0, false, (objectClass=*), ["1.1"] }, message id 2147483647. */
    static final byte[] PROBE = {0x30, 0x2d, 0x02, 0x04, 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff,
        0x63, 0x25, 0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01, 0x01, 0x00,
        (byte) 0x87, 0x0b, 'o', 'b', 'j', 'e', 'c', 't', 'C', 'l', 'a', 's', 's',
        0x30, 0x05, 0x04, 0x03, '1', '.', '1'};

    static void scan() {
        long now = System.nanoTime();
        for (WatchedSocket s : LIVE) {
            long since = s.awaitingSince;
            long limit = TimeUnit.MILLISECONDS.toNanos(s.probing ? probeDeadlineMillis : deadlineMillis);
            if (since != 0 && now - since > limit) {
                System.err.println("portcullis: closed an LDAP connection to " + s.getRemoteSocketAddress()
                        + ": no reply in " + TimeUnit.NANOSECONDS.toMillis(limit) + " ms (its server gone)");
                try {
                    s.close();
                } catch (IOException e) {
                    LIVE.remove(s);
                }
            } else if (since == 0 && s.replied && now - s.lastActivity > TimeUnit.MILLISECONDS.toNanos(probeIdleMillis)) {
                s.probe();
            }
        }
    }

    /**
     * JNDI's pool key compares the factories' names with it (ClientId
     * invokes compare(Object, Object) with the two class names): equal
     * names, one pool per server and identity.
     */
    @Override
    public int compare(Object a, Object b) {
        return String.valueOf(a).compareTo(String.valueOf(b));
    }

    /**
     * Refused: JNDI then asks for a connected socket with the host it was
     * given (the decision plain / TLS needs it before the socket exists).
     */
    @Override
    public Socket createSocket() throws SocketException {
        throw new SocketException("connected sockets only (the endpoint decides plain or TLS)");
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        return plain(host, port) ? watched(new InetSocketAddress(host, port), null) : tls(host, port, null);
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
        InetSocketAddress local = new InetSocketAddress(localHost, localPort);
        return plain(host, port) ? watched(new InetSocketAddress(host, port), local) : tls(host, port, local);
    }

    /** By address (no host name to match): TLS. */
    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        return tls(host.getHostAddress(), port, null);
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
        return tls(address.getHostAddress(), port, new InetSocketAddress(localAddress, localPort));
    }

    /** One connect attempt's bound, within connectMillis (1 s). */
    static volatile int attemptMillis = 1000;
    /** Connect attempts made (tests). */
    static final java.util.concurrent.atomic.AtomicLong ATTEMPTS = new java.util.concurrent.atomic.AtomicLong();

    /**
     * Connected to Portcullis's LLDAP, retried within connectMillis in
     * attempts of attemptMillis (HA follow-ups 4, VM run 47611206565: after
     * an LLDAP pod's node went away, until Kubernetes took it out of the
     * Service (~40 s), a new connection through the Service could land on
     * it and wait Keycloak's whole 5 s connect timeout; each attempt is a
     * new connection the Service balances again, so the next one most
     * likely reaches the live pod; in-cluster connects take milliseconds).
     */
    private static Socket watched(InetSocketAddress to, SocketAddress local) throws IOException {
        long end = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(connectMillis);
        IOException last = null;
        while (true) {
            long left = TimeUnit.NANOSECONDS.toMillis(end - System.nanoTime());
            if (left <= 0) {
                throw last != null ? last : new java.net.SocketTimeoutException("connect timed out");
            }
            WatchedSocket s = new WatchedSocket();
            ATTEMPTS.incrementAndGet();
            long t0 = System.nanoTime();
            try {
                if (local != null) {
                    s.bind(local);
                }
                s.connect(new InetSocketAddress(to.getHostString(), to.getPort()), (int) Math.max(1, Math.min(attemptMillis, left)));
                return s;
            } catch (IOException e) {
                s.close();
                last = e;
                // A fast failure (refused, unreachable): a short pause first.
                long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
                if (took < 100) {
                    try {
                        Thread.sleep(100 - took);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw e;
                    }
                }
            }
        }
    }

    /**
     * A TLS socket from the JVM's default SSLContext, connected, endpoint
     * identification LDAPS (JNDI's own for ldaps; it handshakes it).
     */
    static SSLSocket tls(String host, int port, SocketAddress local) throws IOException {
        SSLSocket s;
        try {
            s = (SSLSocket) SSLContext.getDefault().getSocketFactory().createSocket();
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("no TLS for " + host + ":" + port, e);
        }
        try {
            SSLParameters p = s.getSSLParameters();
            p.setEndpointIdentificationAlgorithm("LDAPS");
            s.setSSLParameters(p);
            if (local != null) {
                s.bind(local);
            }
            s.connect(new InetSocketAddress(host, port), connectMillis);
        } catch (IOException e) {
            s.close();
            throw e;
        }
        return s;
    }

    /** A socket that knows since when a reply is awaited (0: none). */
    static final class WatchedSocket extends Socket {
        volatile long awaitingSince;
        /** The awaited reply is a probe's (its shorter deadline). */
        volatile boolean probing;
        /** A reply was ever read (the connection is up and bound). */
        volatile boolean replied;
        volatile long lastActivity = System.nanoTime();
        /** JNDI's writes and the probe's, one at a time (whole messages). */
        private final Object writeLock = new Object();
        private InputStream in;
        private OutputStream out;
        private OutputStream raw;

        /** The probe, written only while nothing is awaited (under the write lock). */
        void probe() {
            synchronized (writeLock) {
                if (awaitingSince != 0 || isClosed() || raw == null) {
                    return;
                }
                try {
                    probing = true;
                    awaiting();
                    raw.write(PROBE);
                    raw.flush();
                    lastActivity = System.nanoTime();
                } catch (IOException e) {
                    try {
                        close();
                    } catch (IOException ignored) {
                        // closed anyway
                    }
                }
            }
        }

        private void readSome() {
            awaitingSince = 0;
            probing = false;
            replied = true;
            lastActivity = System.nanoTime();
        }

        @Override
        public void connect(SocketAddress endpoint, int timeout) throws IOException {
            super.connect(endpoint, timeout);
            LIVE.add(this);
        }

        @Override
        public synchronized InputStream getInputStream() throws IOException {
            if (in == null) {
                in = new FilterInputStream(super.getInputStream()) {
                    @Override
                    public int read() throws IOException {
                        int b = super.read();
                        if (b >= 0) {
                            readSome();
                        }
                        return b;
                    }

                    @Override
                    public int read(byte[] buf, int off, int len) throws IOException {
                        int n = super.read(buf, off, len);
                        if (n > 0) {
                            readSome();
                        }
                        return n;
                    }
                };
            }
            return in;
        }

        @Override
        public synchronized OutputStream getOutputStream() throws IOException {
            if (out == null) {
                raw = super.getOutputStream();
                out = new FilterOutputStream(raw) {
                    @Override
                    public void write(int b) throws IOException {
                        synchronized (writeLock) {
                            awaiting();
                            super.out.write(b);
                            lastActivity = System.nanoTime();
                        }
                    }

                    @Override
                    public void write(byte[] buf, int off, int len) throws IOException {
                        synchronized (writeLock) {
                            awaiting();
                            super.out.write(buf, off, len);
                            lastActivity = System.nanoTime();
                        }
                    }

                    @Override
                    public void flush() throws IOException {
                        synchronized (writeLock) {
                            super.out.flush();
                        }
                    }
                };
            }
            return out;
        }

        private void awaiting() {
            if (awaitingSince == 0) {
                long now = System.nanoTime();
                awaitingSince = now == 0 ? 1 : now;
            }
        }

        @Override
        public synchronized void close() throws IOException {
            LIVE.remove(this);
            super.close();
        }
    }
}
