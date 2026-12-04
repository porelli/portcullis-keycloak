package eu.portcullis.signin;

import java.util.Map;
import org.keycloak.Config;
import org.keycloak.cookie.CookieProvider;
import org.keycloak.cookie.CookieProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ServerInfoAwareProviderFactory;

/**
 * The cookie provider {@code default}, overriding Keycloak's own (same id, a
 * higher {@link #order()}: Keycloak keeps the highest order of one id) with
 * {@link DirectoryOutageCookies}, and the server-info marker CI's smoke run
 * checks.
 */
public final class DirectoryOutageCookiesFactory implements CookieProviderFactory, ServerInfoAwareProviderFactory {
    static final Map<String, String> MARKER = Map.of("portcullis", "directory-outage");

    @Override
    public CookieProvider create(KeycloakSession session) {
        return new DirectoryOutageCookies(session);
    }

    @Override
    public void init(Config.Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return "default";
    }

    @Override
    public int order() {
        return 1;
    }

    @Override
    public Map<String, String> getOperationalInfo() {
        return MARKER;
    }
}
