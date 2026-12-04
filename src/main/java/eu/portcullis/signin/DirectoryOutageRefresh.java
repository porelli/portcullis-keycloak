package eu.portcullis.signin;

import jakarta.ws.rs.WebApplicationException;
import java.util.function.BiPredicate;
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
import org.keycloak.protocol.oidc.refresh.RefreshTokenException;
import org.keycloak.protocol.oidc.refresh.RefreshTokenContext;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider;
import org.keycloak.representations.AccessToken;
import org.keycloak.representations.RefreshToken;
import org.keycloak.services.managers.UserSessionManager;
import org.keycloak.util.TokenUtil;

/**
 * {@code portcullis-directory-outage}, a refresh-token provider above
 * Keycloak's own (contract §8.1 "The user directory unavailable"): it takes
 * a refresh only when the token's user session is live and its user can't
 * be read from the directory ({@link DirectoryOutage#session}), and answers
 * 503 {@code temporarily_unavailable} — never {@code invalid_grant}, which
 * oauth2-proxy treats as final and clears its session for. Nothing is
 * issued and nothing is changed; once the directory answers, Keycloak's own
 * provider decides as before (a user deleted in LLDAP: {@code invalid_grant}).
 * It issues no token; everything but a refresh it takes — token issuance,
 * revocation and its lock — is Keycloak's default provider's.
 */
public class DirectoryOutageRefresh implements RefreshTokenProvider {
    static final String PROVIDER_ID = "portcullis-directory-outage";
    private static final Logger LOG = Logger.getLogger(DirectoryOutageRefresh.class);

    private final KeycloakSession session;
    private final BiPredicate<RealmModel, UserSessionModel> outage;

    public DirectoryOutageRefresh(KeycloakSession session) {
        this(session, DirectoryOutage::session);
    }

    DirectoryOutageRefresh(KeycloakSession session, BiPredicate<RealmModel, UserSessionModel> outage) {
        this.session = session;
        this.outage = outage;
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

    /**
     * Asked only after Keycloak verified the old refresh token (HA final
     * review, checked in 26.8.1's bytecode: RefreshTokenGrantType.process
     * calls TokenManager.verifyRefreshToken — the realm key's signature,
     * the issuer, the realm's and client's not-before, active, azp = the
     * authenticated client, the confirmation binding — before it picks a
     * provider), so a forged, expired or another client's token still gets
     * Keycloak's invalid_grant; this 503 only ever answers a valid token of
     * a live session in the outage.
     */
    @Override
    public boolean supports(RefreshTokenContext ctx) {
        RefreshToken token = ctx.oldRefreshToken();
        RealmModel realm = session.getContext().getRealm();
        if (realm == null || token == null || token.getSessionId() == null) {
            return false;
        }
        return outage.test(realm, userSession(realm, token));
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
        LOG.warn("portcullis: token refresh answered 503: the user directory is unavailable (the session is kept)");
        EventBuilder event = ctx.grantContext() == null ? null : ctx.grantContext().getEvent();
        if (event != null) {
            event.detail(Details.REASON, DirectoryOutage.ERROR_DESCRIPTION).error(DirectoryOutage.ERROR);
        }
        throw refusal();
    }

    /** The 503 answer, thrown past the grant (it catches only OAuth errors, which it would make a 400). */
    protected RuntimeException refusal() {
        return new WebApplicationException(DirectoryOutage.refreshAnswer());
    }

    /**
     * Keycloak's own revocation, always (security review): the revocation
     * endpoint picks the provider the token names (this one issues none), but
     * a revocation routed here must still revoke — never a no-op.
     */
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
        if (p == null || p instanceof DirectoryOutageRefresh) {
            throw new IllegalStateException("Keycloak's default refresh-token provider is missing");
        }
        return p;
    }

    @Override
    public String getProviderId() {
        return PROVIDER_ID;
    }
}
