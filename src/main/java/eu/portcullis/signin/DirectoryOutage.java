package eu.portcullis.signin;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import org.keycloak.TokenVerifier;
import org.keycloak.common.VerificationException;
import org.keycloak.cookie.CookieProvider;
import org.keycloak.cookie.CookieType;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.StorageUnavailableUserModelDelegate;
import org.keycloak.representations.AccessToken;
import org.keycloak.services.Urls;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.util.TokenUtil;

/**
 * A user directory outage (contract §8.1 "The user directory unavailable"):
 * Keycloak couldn't read a federated user from its directory (LLDAP, the
 * LDAP federation with {@code cachePolicy NO_CACHE}, so every SSO check and
 * every token refresh reads it). Keycloak then hands out a
 * {@link StorageUnavailableUserModelDelegate}, which reads as a disabled
 * user: stock, the authorize expires the SSO cookie and a refresh answers
 * {@code invalid_grant "User disabled"}, which oauth2-proxy takes as final.
 * A few seconds of LDAP outage (a Postgres failover under LLDAP, a lost
 * lldap pod) then signed every browser that touched Keycloak out for good
 * (core Task 33b). Here, the SSO cookie and the session are kept and the
 * request is answered "temporarily unavailable" (503, retry): nobody signs
 * in or passes SSO while the directory can't confirm them, and once it
 * answers, the stock checks decide as before (a user deleted in LLDAP is
 * refused and signed out exactly as without this).
 */
final class DirectoryOutage {
    private static final org.jboss.logging.Logger LOG = org.jboss.logging.Logger.getLogger(DirectoryOutage.class);

    /** The login message (theme-resources) of the 503 page. */
    static final String MESSAGE = "portcullisDirectoryUnavailable";
    /** Seconds a client should wait before retrying. */
    static final String RETRY_AFTER = "30";
    /** The OAuth error of a refresh during an outage (never invalid_grant: oauth2-proxy keeps its session). */
    static final String ERROR = "temporarily_unavailable";
    static final String ERROR_DESCRIPTION = "The user directory is unavailable: try again";

    /** Keycloak's own identity-cookie check (AuthenticationManager's is private). */
    private static final TokenVerifier.TokenTypeCheck IDENTITY_COOKIE = new TokenVerifier.TokenTypeCheck(List.of(TokenUtil.TOKEN_TYPE_KEYCLOAK_ID));

    private DirectoryOutage() {
    }

    /** Keycloak couldn't read this user from its directory (the federation's provider failed). */
    static boolean unavailable(UserModel user) {
        return user instanceof StorageUnavailableUserModelDelegate;
    }

    /**
     * A live user session (Keycloak's own idle / max checks) whose user only
     * fails because its directory can't be read. Anything else — no session,
     * an expired one, a user that is gone or disabled with the directory
     * answering — is false: the stock code decides.
     */
    static boolean session(RealmModel realm, UserSessionModel us) {
        // Offline sessions too (Task 33b final review M1): Keycloak 26.8.1's
        // isSessionValid applies the offline idle / max-lifespan rules when
        // us.isOffline() (SessionExpirationUtils, checked in its bytecode;
        // there is no separate isOfflineSessionValid). DirectoryOutageTest
        // runs it on an offline session past the online limits.
        return session(us, s -> AuthenticationManager.isSessionValid(realm, s));
    }

    /** {@link #session(RealmModel, UserSessionModel)} with Keycloak's validity check given (tests). */
    static boolean session(UserSessionModel us, Predicate<UserSessionModel> valid) {
        // A session being logged out (LOGGING_OUT and after) is no outage:
        // the logout's cookie expiry runs before the session is removed.
        return us != null && (us.getState() == null || us.getState() == UserSessionModel.State.LOGGED_IN)
                && valid.test(us) && unavailable(us.getUser());
    }

    /**
     * The browser's identity cookie: verified as Keycloak verifies it
     * (signature by the realm's key, a subject, issuer, active, the identity
     * cookie's type — never the default Bearer type check —, not before the
     * realm's not-before), and its user session in the
     * outage ({@link #session}). Any doubt is false (stock).
     */
    static boolean cookie(KeycloakSession session, RealmModel realm) {
        return identity(session, realm, session.getProvider(CookieProvider.class).get(CookieType.IDENTITY));
    }

    /** {@link #cookie} on the identity cookie's value {@code raw}. */
    static boolean identity(KeycloakSession session, RealmModel realm, String raw) {
        if (raw == null || raw.isEmpty()) {
            return false;
        }
        AccessToken token;
        try {
            TokenVerifier<AccessToken> v = TokenVerifier.create(raw, AccessToken.class)
                    .withChecks(TokenVerifier.SUBJECT_EXISTS_CHECK, new TokenVerifier.RealmUrlCheck(Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName())),
                            TokenVerifier.IS_ACTIVE, IDENTITY_COOKIE);
            SignatureProvider sp = session.getProvider(SignatureProvider.class, v.getHeader().getAlgorithm().name());
            if (sp == null) {
                LOG.debug("portcullis: directory outage check: no signature provider for the identity cookie");
                return false;
            }
            v.verifierContext(sp.verifier(v.getHeader().getKeyId()));
            token = v.verify().getToken();
        } catch (VerificationException | RuntimeException e) {
            LOG.debug("portcullis: directory outage check: the identity cookie doesn't verify");
            return false;
        }
        if (token.getSessionId() == null || token.getIat() < realm.getNotBefore()) {
            LOG.debug("portcullis: directory outage check: no session id, or issued before the realm's not-before");
            return false;
        }
        UserSessionModel us = session.sessions().getUserSession(realm, token.getSessionId());
        boolean down = session(realm, us);
        LOG.debugf("portcullis: directory outage check: session %s, user %s: %s", us == null ? "missing" : "found",
                us == null || us.getUser() == null ? "-" : us.getUser().getClass().getSimpleName(), down ? "outage" : "no outage");
        return down;
    }

    /** The token endpoint's answer to a refresh during an outage: 503, retryable, never invalid_grant. */
    static Response refreshAnswer() {
        return Response.status(Response.Status.SERVICE_UNAVAILABLE)
                .type(MediaType.APPLICATION_JSON_TYPE)
                .header("Retry-After", RETRY_AFTER)
                .header("Cache-Control", "no-store")
                .entity(refreshBody())
                .build();
    }

    /** The OAuth error body of {@link #refreshAnswer}. */
    static Map<String, String> refreshBody() {
        return Map.of("error", ERROR, "error_description", ERROR_DESCRIPTION);
    }
}
