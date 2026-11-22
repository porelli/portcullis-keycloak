package eu.portcullis.signin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionContext.Status;
import org.keycloak.models.Constants;
import org.keycloak.services.managers.AuthenticationManager;

/** The "Let through" page (contract §8.1 "Let through"): only after a real interactive sign-in, once, the host escaped. */
class LetThroughTest {
    static final SigninConfig CFG = Configs.of("\"passkey_device\", \"passkey_synced\", \"password\", \"security_key\", \"totp\", \"yubikey_cert\"", false, "", "");

    /** A RequiredActionContext over a Flow's authentication session and a later request's event builder. */
    static final class Action {
        final Flow signIn = new Flow();
        final Flow later = new Flow();
        final Flow.Person alice = signIn.person("u-alice", "alice");
        Status status;
        String kindAtSuccess;
        final RequiredActionContext context;

        Action() {
            signIn.user = alice.model;
            context = Fake.named("required action")
                    .on("getAuthenticationSession", a -> signIn.authSession)
                    .on("getEvent", a -> later.event)
                    .on("getUser", a -> alice.model)
                    .on("success", a -> {
                        kindAtSuccess = later.eventDetails().get(History.KIND);
                        return status = Status.SUCCESS;
                    })
                    .on("challenge", a -> status = Status.CHALLENGE)
                    .on("getStatus", a -> status)
                    .on("getSession", a -> signIn.session)
                    .on("getRealm", a -> signIn.realm)
                    .on("form", a -> signIn.context.form())
                    .as(RequiredActionContext.class);
        }

        /** A password sign-in that ended in portcullis-template. */
        Action password() {
            signIn.authNotes.put(PasswordForm.METHOD_NOTE, PasswordForm.PASSWORD);
            History.onSuccess(signIn.context, Set.of("password"), Set.of("password"), History.SIGN_IN);
            return this;
        }

        LetThroughPage page() {
            return (LetThroughPage) signIn.formAttributes.get(LetThrough.ATTRIBUTE);
        }
    }

    static LetThrough action() {
        return new LetThrough(() -> CFG);
    }

    @Test
    void triggeredOnceAfterAnInteractiveSignIn() {
        Action a = new Action().password();
        action().evaluateTriggers(a.context);
        assertEquals(Set.of(LetThrough.ID), a.signIn.requiredActions);
        assertEquals("true", a.signIn.authNotes.get(LetThrough.DONE_NOTE));
        // Keycloak evaluates the triggers again after every required action: never a second time.
        a.signIn.requiredActions.clear();
        action().evaluateTriggers(a.context);
        assertTrue(a.signIn.requiredActions.isEmpty());
    }

    @Test
    void eachMethodCounts() {
        for (Map.Entry<String, String> note : Map.of(
                PasskeyAuthenticator.KIND_NOTE, "security_key",
                X509Authenticator.METHOD_NOTE, X509Authenticator.YUBIKEY_CERT,
                PasswordForm.METHOD_NOTE, PasswordForm.PASSWORD).entrySet()) {
            Action a = new Action();
            a.signIn.authNotes.put(note.getKey(), note.getValue());
            action().evaluateTriggers(a.context);
            assertEquals(Set.of(LetThrough.ID), a.signIn.requiredActions, note.getKey());
        }
    }

    @Test
    void neverOnSsoReuse() {
        // auth-cookie signed in alone: no method note (also what prompt=none gives).
        Action a = new Action();
        a.signIn.authNotes.put(CookieAuthenticator.SSO_NOTE, "true");
        History.onSuccess(a.signIn.context, Set.of(), Set.of("security_key"), History.SSO);
        action().evaluateTriggers(a.context);
        assertTrue(a.signIn.requiredActions.isEmpty());
        assertNull(a.signIn.authNotes.get(LetThrough.DONE_NOTE));
    }

    @Test
    void stepUpCounts() {
        Action a = new Action();
        a.signIn.authNotes.put(CookieAuthenticator.SSO_NOTE, "true");
        a.signIn.authNotes.put(PasskeyAuthenticator.KIND_NOTE, "security_key");
        action().evaluateTriggers(a.context);
        assertEquals(Set.of(LetThrough.ID), a.signIn.requiredActions);
    }

    @Test
    void aMethodThatIsOffDoesntCount() {
        Action a = new Action();
        a.signIn.authNotes.put(PasswordForm.METHOD_NOTE, PasswordForm.PASSWORD);
        new LetThrough(Configs::plain).evaluateTriggers(a.context);
        assertTrue(a.signIn.requiredActions.isEmpty());
        new LetThrough(() -> SigninConfig.DENY_ALL).evaluateTriggers(a.context);
        assertTrue(a.signIn.requiredActions.isEmpty());
    }

    @Test
    void notForAnApplicationInitiatedActionAnActionTokenOrWithoutARedirect() {
        Action aia = new Action().password();
        aia.signIn.clientNotes.put(Constants.KC_ACTION, "delete_credential");
        action().evaluateTriggers(aia.context);
        assertTrue(aia.signIn.requiredActions.isEmpty());

        // After the action ran Keycloak drops kc_action, sets kc_action_status and evaluates again.
        Action after = new Action().password();
        after.signIn.clientNotes.put(Constants.KC_ACTION_STATUS, "success");
        action().evaluateTriggers(after.context);
        assertTrue(after.signIn.requiredActions.isEmpty());

        Action executing = new Action().password();
        executing.signIn.clientNotes.put(Constants.KC_ACTION_EXECUTING, "delete_credential");
        action().evaluateTriggers(executing.context);
        assertTrue(executing.signIn.requiredActions.isEmpty());

        Action token = new Action().password();
        token.signIn.authNotes.put(AuthenticationManager.END_AFTER_REQUIRED_ACTIONS, "true");
        action().evaluateTriggers(token.context);
        assertTrue(token.signIn.requiredActions.isEmpty());

        Action none = new Action().password();
        none.signIn.redirectUri = null;
        action().evaluateTriggers(none.context);
        assertTrue(none.signIn.requiredActions.isEmpty());
    }

    @Test
    void challengeShowsTheHostAndContinueReappliesTheHistory() {
        Action a = new Action().password();
        a.signIn.redirectUri = "https://Files.Example.org/apps/oidc/callback?x=1";
        action().requiredActionChallenge(a.context);
        assertEquals(Status.CHALLENGE, a.status);
        assertEquals(LetThrough.PAGE, a.signIn.page);
        assertEquals("files.example.org", a.page().getHost());

        action().processAction(a.context);
        assertEquals(Status.SUCCESS, a.status);
        assertEquals(History.SIGN_IN, a.kindAtSuccess);
    }

    @Test
    void challengeWithoutAnInteractiveSignInIsSilent() {
        // An administrator put it on a person by hand: no page after the SSO cookie.
        Action a = new Action();
        History.onSuccess(a.signIn.context, Set.of(), Set.of("security_key"), History.SSO);
        action().requiredActionChallenge(a.context);
        assertEquals(Status.SUCCESS, a.status);
        assertNull(a.signIn.page);
        assertEquals(History.SSO, a.kindAtSuccess);
    }

    @Test
    void hostOfTheRedirect() {
        assertEquals("cloud.example.com", LetThrough.host("https://cloud.example.com/cb", null));
        assertEquals("cloud.example.com", LetThrough.host("https://cloud.example.com:8443/cb", "n:https://evil.test/"));
        assertNull(LetThrough.host(null, null));
        assertNull(LetThrough.host("not a uri", null));
        assertNull(LetThrough.host("/relative", null));
        assertNull(LetThrough.host("https://[::1]/cb", null));
        assertNull(LetThrough.host("https://xn--e1afmkfd.example.com_/cb", null));
        assertEquals("localhost", LetThrough.host("http://localhost:18081/cb", null));
    }

    @Test
    void forwardAuthNamesTheAppFromItsState() {
        String cb = "https://auth.example.com/oauth2/callback";
        assertEquals("files.example.com", LetThrough.host(cb, "abc123:https://files.example.com/some/path?q=1"));
        assertEquals("example.com", LetThrough.host(cb, "abc123:https://example.com/"));
        assertEquals("a.b.example.com", LetThrough.host(cb, "n:https://A.B.example.com/"));
        // oauth2-proxy 7.15 query-escapes the URL in its state.
        assertEquals("hwk.portcullis.local", LetThrough.host("https://auth.portcullis.local/oauth2/callback",
                "0lWeTIvMS_2jYLWP0Tj5PR-3mi8Nwgw1FdjfLVg6vTc:https%3A%2F%2Fhwk.portcullis.local%2F"));
        assertEquals("auth.example.com", LetThrough.host(cb, "n:https%3A%2F%2Fevil.test%2F"));
        assertEquals("auth.example.com", LetThrough.host(cb, "n:https%3A%2F%2Fexample.com.evil.test%2F"));
        assertEquals("auth.example.com", LetThrough.host(cb, "n:https%3A%2F%2F%zz"));
        // Outside the domain, a look-alike or no URL: the callback's own host.
        assertEquals("auth.example.com", LetThrough.host(cb, "n:https://evil.test/"));
        assertEquals("auth.example.com", LetThrough.host(cb, "n:https://notexample.com/"));
        assertEquals("auth.example.com", LetThrough.host(cb, "n:https://example.com.evil.test/"));
        assertEquals("auth.example.com", LetThrough.host(cb, "n:javascript:alert(1)"));
        assertEquals("auth.example.com", LetThrough.host(cb, "no-colon"));
        assertEquals("auth.example.com", LetThrough.host(cb, null));
        // The extra-domain proxy: a relative URL, the callback is on the app's host.
        assertEquals("app.other.org", LetThrough.host("https://app.other.org/oauth2/callback", "n:/dashboard"));
        // Only for oauth2-proxy's callback path.
        assertEquals("auth.example.com", LetThrough.host("https://auth.example.com/cb", "n:https://files.example.com/"));
    }

    @Test
    void pageEscapesAndContinuesToTheLoginAction() throws Exception {
        Map<String, Object> url = Map.of("loginAction", "https://auth.example.com/realms/portcullis/login-actions/required-action?execution=portcullis-let-through&client_id=a&tab_id=b",
                "resourcesPath", "/resources/x/login/portcullis");
        String html = NeedsStrongerTemplateTest.render(LetThrough.PAGE,
                Map.of(LetThrough.ATTRIBUTE, LetThroughPage.of("<b>x</b>"), "url", url)).replaceAll("\\s+", " ");
        assertTrue(html.contains("Let through — opening &lt;b&gt;x&lt;/b&gt;…"), html);
        assertFalse(html.contains("<b>x"), html);
        assertTrue(html.contains("<form id=\"portcullis-let-through-form\" action=\"https://auth.example.com/realms/portcullis/login-actions/required-action?execution=portcullis-let-through&amp;client_id=a&amp;tab_id=b\" method=\"post\">"), html);
        assertTrue(html.contains("<noscript><input id=\"portcullis-let-through-continue\""), html);
        assertTrue(html.contains("<script src=\"/resources/x/login/portcullis/js/portcullis-let-through.js\"></script>"), html);
        assertFalse(html.contains("<script>"), html);

        String app = NeedsStrongerTemplateTest.render(LetThrough.PAGE,
                Map.of(LetThrough.ATTRIBUTE, LetThroughPage.of(null), "url", url));
        assertTrue(app.contains("Let through — opening the app…"), app);
    }
}
