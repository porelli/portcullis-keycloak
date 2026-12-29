package eu.portcullis.signin;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * {@code portcullis-directory-only} (contract §8.1 "Directory people only"):
 * REQUIRED right after the step that identifies the account in every flow
 * of the {@code portcullis} realm that can issue a person a session — the
 * browser flow (after the SSO cookie / sign-in methods, so the cookie path
 * is checked too; the Hub's access-flow copies carry it), the invite
 * identity provider's first-login and post-login flows, the direct grant
 * and reset-credentials flows. Success for a directory person only
 * ({@link DirectoryOnly.Kind#PERSON}, as the impersonation start requires):
 * a service account never signs in through a flow (client credentials
 * runs none), so one that reaches a flow is refused too. Otherwise the
 * refusal ({@link DirectoryOnly#refuse}), again on every post: it never
 * succeeds for a refused account.
 */
public final class DirectoryOnlyAuthenticator implements Authenticator {
    @Override
    public void authenticate(AuthenticationFlowContext context) {
        UserModel user = context.getUser();
        if (DirectoryOnly.of(context.getRealm(), user) != DirectoryOnly.Kind.PERSON) {
            DirectoryOnly.refuse(context, user, DirectoryOnlyAuthenticatorFactory.PROVIDER_ID);
            return;
        }
        context.success();
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        authenticate(context);
    }

    /** The check runs without a user too (and refuses): Keycloak's own "no user" error would hide the cause. */
    @Override
    public boolean requiresUser() {
        return false;
    }

    @Override
    public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
        return true;
    }

    @Override
    public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

    @Override
    public void close() {}
}
