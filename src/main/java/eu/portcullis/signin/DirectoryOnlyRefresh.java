package eu.portcullis.signin;

import jakarta.ws.rs.WebApplicationException;
import org.jboss.logging.Logger;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.TokenManager;
import org.keycloak.protocol.oidc.refresh.DefaultRefreshTokenProviderFactory;
import org.keycloak.protocol.oidc.refresh.InitialRefreshTokenContext;
import org.keycloak.protocol.oidc.refresh.RefreshTokenContext;
import org.keycloak.protocol.oidc.refresh.RefreshTokenException;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.RefreshToken;
import org.keycloak.services.managers.UserSessionManager;
import org.keycloak.util.TokenUtil;

/**
 * {@code portcullis-directory-only} as a refresh-token provider (contract
 * §8.1 "Directory people only"): a refresh grant never runs the
 * authentication flows, so their check doesn't reach it. In the
 * {@code portcullis} realm this provider takes every refresh (and offline
 * token) whose user session's user isn't a directory person or a service
 * account ({@link DirectoryOnly#of}) and answers 400 {@code invalid_grant}
 * (oauth2-proxy treats it as final and drops its session) with the event
 * error {@link DirectoryOnly#ERROR}; nothing is issued. Asked after
 * Keycloak verified the token (signature, issuer, not-before, active, azp,
 * binding: {@code RefreshTokenGrantType.process}, 26.8.1), below
 * {@code portcullis-directory-outage} (a directory person the directory
 * can't load is the outage's 503, never this). Everything else — issuing,
 * revoking, its lock — is Keycloak's default provider's. The master realm is
 * never touched.
 */
public class DirectoryOnlyRefresh implements RefreshTokenProvider {
    static final String PROVIDER_ID = "portcullis-directory-only";
    private static final Logger LOG = Logger.getLogger(DirectoryOnlyRefresh.class);

    private final KeycloakSession session;

    public DirectoryOnlyRefresh(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public boolean supports(InitialRefreshTokenContext initialRefreshTokenCtx) {
        return false;
    }

    /** Never asked ({@link #supports(InitialRefreshTokenContext)} is false); if it were: Keycloak's own. */
    @Override
    public RefreshToken generateRefreshToken(InitialRefreshTokenContext initialRefreshTokenCtx) throws RefreshTokenException {
        return stock().generateRefreshToken(initialRefreshTokenCtx);
    }

    @Override
    public boolean supports(RefreshTokenContext ctx) {
        RefreshToken token = ctx.oldRefreshToken();
        RealmModel realm = session.getContext().getRealm();
        if (!DirectoryOnly.guarded(realm) || token == null || token.getSessionId() == null) {
            return false;
        }
        UserSessionModel us = userSession(realm, token);
        if (us == null) {
            return false; // no live session: Keycloak's own invalid_grant
        }
        return DirectoryOnly.of(realm, us.getUser()) == DirectoryOnly.Kind.REFUSED;
    }

    /** The token's user session, found as Keycloak's own validation finds it. */
    protected UserSessionModel userSession(RealmModel realm, RefreshToken token) {
        if (TokenUtil.TOKEN_TYPE_OFFLINE.equals(token.getType())) {
            return new UserSessionManager(session).findOfflineUserSession(realm, token.getSessionId());
        }
        if (TokenUtil.TOKEN_TYPE_REFRESH.equals(token.getType())) {
            return session.sessions().getUserSession(realm, token.getSessionId());
        }
        return null;
    }

    @Override
    public TokenManager.AccessTokenResponseBuilder refreshAccessToken(RefreshTokenContext ctx) {
        RealmModel realm = session.getContext().getRealm();
        UserSessionModel us = ctx.oldRefreshToken() == null ? null : userSession(realm, ctx.oldRefreshToken());
        UserModel user = us == null ? null : us.getUser();
        String username = user == null ? null : user.getUsername();
        LOG.warnf("portcullis: token refresh of %s refused: a Keycloak account that isn't in the directory", username);
        EventBuilder event = ctx.grantContext() == null ? null : ctx.grantContext().getEvent();
        if (event != null) {
            if (user != null) {
                event.user(user).detail(Details.USERNAME, username);
            }
            event.detail(Details.REASON, DirectoryOnly.DESCRIPTION).error(DirectoryOnly.ERROR);
        }
        throw refusal();
    }

    /** The 400 answer, thrown past the grant (it catches only OAuth errors, whose event would be invalid_token). */
    protected RuntimeException refusal() {
        return new WebApplicationException(DirectoryOnly.grantAnswer());
    }

    /** Keycloak's own revocation, always: never a no-op. */
    @Override
    public void revokeToken(AccessToken token, UserModel user, ClientModel client, EventBuilder event) {
        stock().revokeToken(token, user, client, event);
    }

    @Override
    public void lockForRevocation(RefreshToken refreshToken) {
        stock().lockForRevocation(refreshToken);
    }

    /** Keycloak's default refresh-token provider (missing = an exception: never a silent no-op). */
    protected RefreshTokenProvider stock() {
        RefreshTokenProvider p = session.getProvider(RefreshTokenProvider.class, DefaultRefreshTokenProviderFactory.PROVIDER_ID);
        if (p == null || p instanceof DirectoryOnlyRefresh || p instanceof DirectoryOutageRefresh) {
            throw new IllegalStateException("Keycloak's default refresh-token provider is missing");
        }
        return p;
    }

    @Override
    public String getProviderId() {
        return PROVIDER_ID;
    }
}
