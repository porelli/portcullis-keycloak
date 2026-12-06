package eu.portcullis.ldapwatch;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.util.Comparator;
import javax.net.SocketFactory;

/**
 * The JDK's plain sockets, pooled by JNDI as ReplyWatchSocketFactory's
 * are (the control: JNDI without the reply watch; the test classpath's
 * jndi.properties names the watch for every context that names none).
 */
public final class PlainSocketFactory extends SocketFactory implements Comparator<Object> {
    private static final PlainSocketFactory DEFAULT = new PlainSocketFactory();

    public static SocketFactory getDefault() {
        return DEFAULT;
    }

    @Override
    public int compare(Object a, Object b) {
        return String.valueOf(a).compareTo(String.valueOf(b));
    }

    @Override
    public Socket createSocket() {
        return new Socket();
    }

    @Override
    public Socket createSocket(String h, int p) throws IOException {
        return new Socket(h, p);
    }

    @Override
    public Socket createSocket(String h, int p, InetAddress l, int lp) throws IOException {
        return new Socket(h, p, l, lp);
    }

    @Override
    public Socket createSocket(InetAddress h, int p) throws IOException {
        return new Socket(h, p);
    }

    @Override
    public Socket createSocket(InetAddress h, int p, InetAddress l, int lp) throws IOException {
        return new Socket(h, p, l, lp);
    }
}
