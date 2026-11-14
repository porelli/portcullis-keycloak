package eu.portcullis.signin;

import java.util.List;
import java.util.Optional;
import java.util.function.Predicate;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationSelectionOption;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * The sign-in page's "Try another way" choices (Keycloak shows the link when
 * the execution has more than one selection): only the methods this
 * authentication can use — the password form while {@code password} is on,
 * {@code pc_method} allows it and the known account may use one; each X.509
 * execution while its own method (its config's {@code portcullis.method}:
 * {@code yubikey_cert} or {@code browser_cert}) is on and allowed and this
 * request presents a leaf its CA issued (both executions show the provider's
 * one display name: without a leaf neither can sign in), never one without a
 * known method; a passkey while a passkey kind is on and allowed; an
 * authenticator-app code while {@code totp} is on and allowed and the known
 * account (never one still to be typed) may use one and has an {@code otp}
 * credential, and this authentication already holds another method (a code
 * is never the only proof).
 * Anything else is kept.
 */
final class Offer {
    private Offer() {}

    static void usableOnly(AuthenticationFlowContext context, SigninConfig cfg) {
        Optional<String> requested = PcMethod.effective(context, cfg);
        UserModel known = context.getUser();
        boolean primary = OtpAuthenticator.primaryDone(context, cfg);
        if (!codeUsable(requested, known, primary, cfg)) {
            hideCode(context);
        }
        List<AuthenticationSelectionOption> options = context.getAuthenticationSelections();
        if (options == null || options.isEmpty()) {
            return;
        }
        RealmModel realm = context.getRealm();
        X509Authenticator x509 = new X509Authenticator(false, () -> cfg);
        Predicate<AuthenticatorConfigModel> presented = c -> x509.presentsOwnLeaf(context, c);
        context.setAuthenticationSelections(options.stream()
                .filter(o -> usable(realm, o.getAuthenticationExecution(), requested, known, primary, cfg, presented))
                .toList());
    }

    /** primary: this authentication already holds a method other than a code ({@link OtpAuthenticator#primaryDone}). */
    static boolean usable(RealmModel realm, AuthenticationExecutionModel e, Optional<String> requested, UserModel known, boolean primary,
            SigninConfig cfg, Predicate<AuthenticatorConfigModel> presented) {
        String authenticator = e == null ? null : e.getAuthenticator();
        if (PasswordFormFactory.PROVIDER_ID.equals(authenticator)) {
            return cfg.on(PasswordForm.PASSWORD) && PcMethod.allows(requested, PasswordForm.PASSWORD)
                    && (known == null || !PasswordForm.refused(known.getUsername()));
        }
        if (X509AuthenticatorFactory.PROVIDER_ID.equals(authenticator)) {
            AuthenticatorConfigModel c = config(realm, e);
            String m = X509Authenticator.method(c);
            return m != null && cfg.on(m) && PcMethod.allows(requested, m) && presented.test(c);
        }
        if (OtpAuthenticatorFactory.PROVIDER_ID.equals(authenticator)) {
            return codeUsable(requested, known, primary, cfg);
        }
        if (PasskeyAuthenticatorFactory.PROVIDER_ID.equals(authenticator)) {
            return Methods.PASSKEY_KINDS.stream().anyMatch(k -> cfg.on(k) && PcMethod.allows(requested, k));
        }
        return true;
    }

    /** Whether the code may be offered: totp on and allowed, the person known, may use one, has one, a primary done. */
    static boolean codeUsable(Optional<String> requested, UserModel known, boolean primary, SigninConfig cfg) {
        return cfg.on(OtpAuthenticator.TOTP) && PcMethod.allows(requested, OtpAuthenticator.TOTP) && known != null
                && primary && OtpAuthenticator.usable(known, cfg);
    }

    /**
     * Keycloak's "Try another way" page doesn't use this filter: it rebuilds
     * its list with the stock {@code AuthenticationSelectionResolver}, which
     * lists every execution of the flow not yet processed. So while the code
     * can't be used, each {@code portcullis-otp} execution of this flow not
     * run yet is marked {@code SKIPPED} in the authentication session: the page
     * never lists it, and the flow passes it by (it would step aside anyway).
     * A {@code portcullis-template} step resets the flow, which clears the
     * statuses, so the code is offered again once a primary method is done.
     */
    static void hideCode(AuthenticationFlowContext context) {
        try {
            org.keycloak.sessions.AuthenticationSessionModel a = context.getAuthenticationSession();
            RealmModel realm = context.getRealm();
            if (a == null || realm == null || context.getTopLevelFlow() == null) {
                return;
            }
            java.util.Deque<String> flows = new java.util.ArrayDeque<>(List.of(context.getTopLevelFlow().getId()));
            java.util.Set<String> seen = new java.util.HashSet<>();
            while (!flows.isEmpty()) {
                String flow = flows.pop();
                if (!seen.add(flow)) {
                    continue;
                }
                for (AuthenticationExecutionModel e : realm.getAuthenticationExecutionsStream(flow).toList()) {
                    if (e.isAuthenticatorFlow() && e.getFlowId() != null) {
                        flows.add(e.getFlowId());
                    } else if (OtpAuthenticatorFactory.PROVIDER_ID.equals(e.getAuthenticator())
                            && !a.getExecutionStatus().containsKey(e.getId())) {
                        a.setExecutionStatus(e.getId(), org.keycloak.sessions.CommonClientSessionModel.ExecutionStatus.SKIPPED);
                    }
                }
            }
        } catch (RuntimeException e) {
            // the page may then list it; selecting it still steps aside (OtpAuthenticator.steps)
        }
    }

    private static AuthenticatorConfigModel config(RealmModel realm, AuthenticationExecutionModel e) {
        if (realm == null || e.getAuthenticatorConfig() == null) {
            return null;
        }
        try {
            return realm.getAuthenticatorConfigById(e.getAuthenticatorConfig());
        } catch (RuntimeException ex) {
            return null;
        }
    }
}
