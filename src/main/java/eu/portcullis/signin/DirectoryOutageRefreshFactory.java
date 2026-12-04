package eu.portcullis.signin;

import java.util.Map;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProviderFactory;
import org.keycloak.provider.ServerInfoAwareProviderFactory;

/**
 * {@code portcullis-directory-outage} ({@link DirectoryOutageRefresh}): asked
 * before Keycloak's own refresh-token providers (a higher {@link #order()}:
 * the token endpoint tries them by descending order), the server-info marker
 * CI's smoke run checks.
 */
public final class DirectoryOutageRefreshFactory implements RefreshTokenProviderFactory, ServerInfoAwareProviderFactory {
    static final Map<String, String> MARKER = Map.of("portcullis", "directory-outage");

    @Override
    public RefreshTokenProvider create(KeycloakSession session) {
        return new DirectoryOutageRefresh(session);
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
        return DirectoryOutageRefresh.PROVIDER_ID;
    }

    /** Above Keycloak's default (0) and OID4VCI's (10). */
    @Override
    public int order() {
        return 100;
    }

    @Override
    public Map<String, String> getOperationalInfo() {
        return MARKER;
    }
}
