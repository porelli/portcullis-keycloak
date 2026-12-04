package eu.portcullis.signin;

import java.util.function.BooleanSupplier;
import org.jboss.logging.Logger;
import org.keycloak.cookie.CookieProvider;
import org.keycloak.cookie.CookieType;
import org.keycloak.cookie.DefaultCookieProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

/**
 * Keycloak's cookie provider ({@code default}, overridden: {@link
 * DirectoryOutageCookiesFactory}), except that it never expires the SSO
 * cookies ({@code KEYCLOAK_IDENTITY}, {@code KEYCLOAK_SESSION}) of a request
 * whose identity cookie is valid and whose user session is live while its
 * user can't be read from the directory ({@link DirectoryOutage#cookie}).
 * Keycloak checks the identity cookie in several places before the sign-in
 * flow runs (the authorize's {@code AuthenticationSessionManager} among
 * them), each expiring it when the check fails — and during a directory
 * outage the check fails because the user reads as disabled. Keeping the
 * cookie grants nothing: it only names the session, which Keycloak checks
 * again on every use; the flow's {@code auth-cookie} then answers the 503
 * page. A logout's cookie is expired as stock: Keycloak's browser logout
 * marks the session LOGGING_OUT before it expires the cookies (and removes
 * the session only after), and a session being logged out is no outage
 * ({@link DirectoryOutage#session}).
 * Everything else is the default provider's.
 */
public final class DirectoryOutageCookies implements CookieProvider {
    private static final Logger LOG = Logger.getLogger(DirectoryOutageCookies.class);

    private final CookieProvider stock;
    private final BooleanSupplier outage;
    private Boolean down;

    public DirectoryOutageCookies(KeycloakSession session) {
        this(new DefaultCookieProvider(session), null, session);
    }

    private DirectoryOutageCookies(CookieProvider stock, BooleanSupplier outage, KeycloakSession session) {
        this.stock = stock;
        this.outage = outage != null ? outage : () -> {
            RealmModel realm = session.getContext().getRealm();
            return realm != null && DirectoryOutage.identity(session, realm, stock.get(CookieType.IDENTITY));
        };
    }

    /** Tests: the stock provider and the outage given. */
    DirectoryOutageCookies(CookieProvider stock, BooleanSupplier outage) {
        this(stock, outage, null);
    }

    @Override
    public void set(CookieType cookieType, String value) {
        changed(cookieType);
        stock.set(cookieType, value);
    }

    @Override
    public void set(CookieType cookieType, String value, int maxAge) {
        changed(cookieType);
        stock.set(cookieType, value, maxAge);
    }

    @Override
    public String get(CookieType cookieType) {
        return stock.get(cookieType);
    }

    @Override
    public void expire(CookieType cookieType) {
        if ((cookieType == CookieType.IDENTITY || cookieType == CookieType.SESSION) && down()) {
            LOG.debugf("portcullis: %s kept: the user directory is unavailable", cookieType.getName());
            return;
        }
        stock.expire(cookieType);
    }

    /**
     * Asked again at every SSO-cookie expiry while it answers true (Task 33b
     * final review M2: a request whose session ends after the first check
     * must not keep its cookie; a logout's ends as LOGGING_OUT); a false
     * is remembered for the request until the identity or session cookie is
     * set again ({@link #changed}).
     */
    private boolean down() {
        if (Boolean.FALSE.equals(down)) {
            return false;
        }
        down = outage.getAsBoolean();
        return down;
    }

    /** The SSO cookies set in this request: the outage is asked anew. */
    private void changed(CookieType cookieType) {
        if (cookieType == CookieType.IDENTITY || cookieType == CookieType.SESSION) {
            down = null;
        }
    }

    @Override
    public void close() {
        stock.close();
    }
}
