package eu.portcullis.signin;

/**
 * What {@code portcullis-let-through.ftl} shows (contract §8.1 "Let
 * through"): the host being opened ({@link LetThrough#host}), or none.
 * Rendered through FreeMarker's HTML auto-escaping only.
 */
public final class LetThroughPage {
    private final String host;

    private LetThroughPage(String host) {
        this.host = host;
    }

    static LetThroughPage of(String host) {
        return new LetThroughPage(host);
    }

    /** The host, or null. */
    public String getHost() {
        return host;
    }
}
