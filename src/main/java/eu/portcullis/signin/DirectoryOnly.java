package eu.portcullis.signin;

import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.List;
import java.util.Map;
import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.component.ComponentModel;
import org.keycloak.events.Details;
import org.keycloak.events.EventType;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * Directory people only (contract §8.1 "Directory people only", user ruling
 * 2026-12-28): in the {@code portcullis} realm a session is issued only to
 * a person the directory holds — a user whose federation link is the id of
 * the realm's LDAP provider ({@link #PROVIDER_NAME}, provider {@code ldap})
 * — or to a client's service account. A Keycloak-local account (created in
 * the admin console or API, or imported before the LDAP user existed) with
 * a directory person's username would otherwise sign in <em>as</em> that
 * person: the Hub, group-gate and the apps trust the forwarded username.
 *
 * <p>Fail closed: no user, no such provider, more than one, a link to any
 * other provider, or a service-account link to a client that is gone or has
 * service accounts off = refused. The refusal is the error page
 * {@link #MESSAGE} (403; a challenge, so brute-force protection counts
 * nothing) — on the direct grant a 400 {@code invalid_grant} — plus a
 * {@code LOGIN_ERROR} with the error {@link #ERROR}. Never a per-account
 * exception: the master realm isn't a Portcullis realm and its flows don't
 * run these checks.
 */
public final class DirectoryOnly {
    private static final Logger LOG = Logger.getLogger(DirectoryOnly.class);

    /** The realm the realm-wide checks (refresh, the session sweep) guard. */
    public static final String REALM = "portcullis";
    /** The name of the realm's LDAP user-storage provider (core's realm-export.json). */
    public static final String PROVIDER_NAME = "lldap";
    /** Its Keycloak provider id. */
    static final String LDAP = "ldap";
    /** The component type of user-storage providers ({@code org.keycloak.storage.UserStorageProvider}, not on this jar's classpath). */
    static final String STORAGE = "org.keycloak.storage.UserStorageProvider";
    /** The event error of every refusal (the Hub's history and doctor read it). */
    public static final String ERROR = "not_in_directory";
    /** The error page's message key. */
    static final String MESSAGE = "portcullisNotInDirectory";
    /** The direct grant's and the refresh's error_description. */
    static final String DESCRIPTION = "This account isn't in the directory; ask your administrator";

    /** What an account is to the check. */
    public enum Kind {
        /** Federated from the realm's LDAP provider: a directory person. */
        PERSON,
        /**
         * A client's service account (client credentials; never a person):
         * kept by the refresh check and the session sweep, refused by every
         * sign-in flow (the authenticator and the template accept
         * {@link #PERSON} only).
         */
        SERVICE_ACCOUNT,
        /** Anything else: refused. */
        REFUSED
    }

    private DirectoryOnly() {}

    /**
     * The id of the realm's directory: its one user-storage component named
     * {@link #PROVIDER_NAME} with provider {@code ldap}; null when there is
     * none or more than one.
     */
    public static String directoryId(RealmModel realm) {
        if (realm == null) {
            return null;
        }
        List<ComponentModel> found = realm.getComponentsStream(realm.getId(), STORAGE)
                .filter(c -> LDAP.equals(c.getProviderId()) && PROVIDER_NAME.equals(c.getName()))
                .limit(2)
                .toList();
        return found.size() == 1 ? found.get(0).getId() : null;
    }

    /** What user is in realm (null user = refused). */
    public static Kind of(RealmModel realm, UserModel user) {
        if (realm == null || user == null) {
            return Kind.REFUSED;
        }
        String link = user.getFederationLink();
        if (link != null) {
            String directory = directoryId(realm);
            return directory != null && directory.equals(link) ? Kind.PERSON : Kind.REFUSED;
        }
        String client = user.getServiceAccountClientLink();
        if (client != null) {
            ClientModel c = realm.getClientById(client);
            return c != null && c.isServiceAccountsEnabled() ? Kind.SERVICE_ACCOUNT : Kind.REFUSED;
        }
        return Kind.REFUSED;
    }

    /** Whether the realm-wide checks apply to realm (the {@code portcullis} realm only; never master). */
    public static boolean guarded(RealmModel realm) {
        return realm != null && REALM.equals(realm.getName());
    }

    /**
     * Refuses this authentication: the event {@link #ERROR} (with the
     * account's username), then the error page — or, inside the realm's
     * direct grant flow, a 400 {@code invalid_grant} — as a challenge that
     * never completes. The account stays set only for the event.
     */
    static void refuse(AuthenticationFlowContext context, UserModel user, String where) {
        RealmModel realm = context.getRealm();
        String username = user == null ? null : user.getUsername();
        if (user == null) {
            LOG.warnf("portcullis: sign-in refused at %s: no account was identified", where);
        } else if (directoryId(realm) == null) {
            LOG.errorf("portcullis: sign-in of %s refused at %s: realm %s has no LDAP provider named %s (exactly one): nobody signs in",
                    username, where, realm == null ? "-" : realm.getName(), PROVIDER_NAME);
        } else {
            LOG.warnf("portcullis: sign-in of %s refused at %s: a Keycloak account that isn't in the directory", username, where);
        }
        // Always a LOGIN_ERROR: the realm stores LOGIN / LOGIN_ERROR (the
        // Hub's sign-in history and doctor read them); inside a broker flow
        // (a setup link) the builder's type would be IDENTITY_PROVIDER_*,
        // in reset credentials RESET_PASSWORD, neither stored.
        context.getEvent().event(EventType.LOGIN);
        if (username != null) {
            context.getEvent().detail(Details.USERNAME, username);
        }
        context.getEvent().detail(Details.REASON, DESCRIPTION).error(ERROR);
        if (directGrant(context)) {
            context.forceChallenge(grantAnswer());
            return;
        }
        Response page = context.form().setError(MESSAGE).createErrorPage(Response.Status.FORBIDDEN);
        context.forceChallenge(page);
    }

    /** Whether this execution runs in the realm's direct grant flow (its top-level flow is the realm's binding). */
    static boolean directGrant(AuthenticationFlowContext context) {
        RealmModel realm = context.getRealm();
        AuthenticationFlowModel top = context.getTopLevelFlow();
        AuthenticationFlowModel grant = realm == null ? null : realm.getDirectGrantFlow();
        return top != null && grant != null && grant.getId() != null && grant.getId().equals(top.getId());
    }

    /** The token endpoint's refusal: 400 {@code invalid_grant}, never cached. */
    static Response grantAnswer() {
        return Response.status(Response.Status.BAD_REQUEST)
                .type(MediaType.APPLICATION_JSON_TYPE)
                .header("Cache-Control", "no-store")
                .entity(grantBody())
                .build();
    }

    /** The OAuth error body of {@link #grantAnswer}. */
    static Map<String, String> grantBody() {
        return Map.of("error", "invalid_grant", "error_description", DESCRIPTION);
    }
}
