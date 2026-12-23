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

    static final String D = "portcullis.example";
    static final String FA = LetThrough.FORWARD_AUTH_CLIENT;
    static final String CB = "https://auth." + D + "/oauth2/callback";
    /** The Hub publishes the core pages and two apps. */
    static final SigninConfig HOSTS = Configs.of(Configs.DEFAULT_METHODS, false, "", "",
            "\"cloud." + D + "\", \"hub." + D + "\", \"people." + D + "\", \"" + D + "\", \"tv.home." + D + "\"");

    static String host(String client, String redirect, String state) {
        return LetThrough.host(client, redirect, state, HOSTS, D);
    }

    @Test
    void hostOfTheRedirect() {
        assertEquals("cloud.example.com", host("nextcloud", "https://cloud.example.com/cb", null));
        assertEquals("cloud.example.com", host("nextcloud", "https://Cloud.Example.com:8443/cb", "n:https://evil.test/"));
        assertNull(host("nextcloud", null, null));
        assertNull(host("nextcloud", "not a uri", null));
        assertNull(host("nextcloud", "/relative", null));
        assertNull(host("nextcloud", "https://[::1]/cb", null));
        assertNull(host("nextcloud", "https://xn--e1afmkfd.example.com_/cb", null));
        assertEquals("localhost", host("nextcloud", "http://localhost:18081/cb", null));
    }

    @Test
    void forwardAuthNamesOnlyAPublishedHostFromItsState() {
        // A published host, plain or query-escaped (oauth2-proxy 7.15), the apex and a deeper one.
        assertEquals("cloud." + D, host(FA, CB, "abc123:https://cloud." + D + "/some/path?q=1"));
        assertEquals("cloud." + D, host(FA, CB, "abc123:https%3A%2F%2Fcloud." + D + "%2Fsome%2Fpath"));
        assertEquals(D, host(FA, CB, "abc123:https://" + D + "/"));
        assertEquals("tv.home." + D, host(FA, CB, "n:https://TV.Home." + D + "/"));
        // A crafted state naming a host under <d> that the Hub doesn't publish: no name at all.
        assertNull(host(FA, CB, "n:https://reset-your-password." + D + "/"));
        assertNull(host(FA, CB, "n:https%3A%2F%2Freset-your-password." + D + "%2F"));
        // Outside the domain (published or not), a look-alike, no URL: no name, never auth.<d>.
        assertNull(host(FA, CB, "n:https://evil.test/"));
        assertNull(host(FA, CB, "n:https://not" + D + "/"));
        assertNull(host(FA, CB, "n:https://cloud." + D + ".evil.test/"));
        assertNull(host(FA, CB, "n:javascript:alert(1)"));
        assertNull(host(FA, CB, "n:/dashboard"));
        assertNull(host(FA, CB, "no-colon"));
        assertNull(host(FA, CB, null));
        assertNull(host(FA, CB, "n:https%3A%2F%2F%zz"));
        // A published host with a port or user info: the host only, still checked.
        assertEquals("cloud." + D, host(FA, CB, "n:https://x@cloud." + D + ":8443/"));
        // auth.<d> itself is never named, even if it were published.
        SigninConfig withAuth = Configs.of(Configs.DEFAULT_METHODS, false, "", "", "\"auth." + D + "\", \"cloud." + D + "\"");
        assertNull(LetThrough.host(FA, CB, "n:https://auth." + D + "/oauth2/auth", withAuth, D));
        assertEquals("cloud." + D, LetThrough.host(FA, CB, "n:https://cloud." + D + "/", withAuth, D));
        // DENY_ALL publishes nothing.
        assertNull(LetThrough.host(FA, CB, "n:https://cloud." + D + "/", SigninConfig.DENY_ALL, D));
    }

    @Test
    void theStateIsReadOnlyForTheMainForwardAuthCallback() {
        String state = "n:https://cloud." + D + "/";
        // An extra-domain app at an apex under a two-label suffix: its own validated callback host.
        assertEquals("example.co.uk", host(FA, "https://example.co.uk/oauth2/callback", "n:https://barclays.co.uk/"));
        assertEquals("example.co.uk", host(FA, "https://example.co.uk/oauth2/callback", state));
        // A duckdns-style parent: never another *.duckdns.org name.
        assertEquals("myhome.duckdns.org", host(FA, "https://myhome.duckdns.org/oauth2/callback", "n:https://bank.duckdns.org/"));
        // An enrolled extra-domain host under <d>'s own parent label structure: its own host.
        assertEquals("app.other.org", host(FA, "https://app.other.org/oauth2/callback", "n:/dashboard"));
        // Another client with its own oauth2-proxy at /oauth2/callback: its own host, never the state.
        assertEquals("auth." + D, host("grafana", CB, state));
        assertEquals("grafana." + D, host("grafana", "https://grafana." + D + "/oauth2/callback", "n:https://hub." + D + "/"));
        // The forward-auth client on a callback that isn't exactly auth.<d>.
        assertEquals("x.auth." + D, host(FA, "https://x.auth." + D + "/oauth2/callback", state));
        // No usable domain: the forward-auth page names nothing (never auth.<d>), the state is never read;
        // another client still shows its own validated host.
        assertNull(LetThrough.host(FA, CB, state, HOSTS, null));
        assertNull(LetThrough.host(FA, "https://example.co.uk/oauth2/callback", state, HOSTS, null));
        assertEquals("cloud.example.com", LetThrough.host("nextcloud", "https://cloud.example.com/cb", state, HOSTS, null));
    }

    @Test
    void theDomainComesFromThePortalUrl() {
        assertEquals(D, LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", "https://" + D + "/")::get));
        assertEquals(D, LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", " https://Portcullis.Example:8443/x ")::get));
        assertNull(LetThrough.domain(Map.<String, String>of()::get));
        assertNull(LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", "ftp://" + D + "/")::get));
        assertNull(LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", "https://u@" + D + "/")::get));
        assertNull(LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", "not a url")::get));
        assertNull(LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", "https://" + D + "./")::get), "a trailing dot");
        assertNull(LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", "HTTPS://" + D + "/")::get), "an upper-case scheme");
        assertNull(LetThrough.domain(Map.of("PORTCULLIS_PORTAL_URL", "https://user:pw@" + D + "/")::get), "user info");
        assertNull(LetThrough.domain(k -> {
            throw new SecurityException("no env");
        }));
    }

    @Test
    void challengeNamesThePublishedForwardAuthApp() {
        Action a = new Action().password();
        a.signIn.clientId = FA;
        a.signIn.redirectUri = CB;
        a.signIn.clientNotes.put("state", "n:https%3A%2F%2Fcloud." + D + "%2F");
        SigninConfig cfg = Configs.of("\"passkey_device\", \"passkey_synced\", \"password\", \"security_key\", \"totp\", \"yubikey_cert\"",
                false, "", "", "\"cloud." + D + "\"");
        Map<String, String> env = Map.of("PORTCULLIS_PORTAL_URL", "https://" + D + "/");
        new LetThrough(() -> cfg, env::get).requiredActionChallenge(a.context);
        assertEquals("cloud." + D, a.page().getHost());

        Action crafted = new Action().password();
        crafted.signIn.clientId = FA;
        crafted.signIn.redirectUri = CB;
        crafted.signIn.clientNotes.put("state", "n:https://reset-your-password." + D + "/");
        new LetThrough(() -> cfg, env::get).requiredActionChallenge(crafted.context);
        assertEquals(Status.CHALLENGE, crafted.status);
        assertNull(crafted.page().getHost(), "a crafted, unpublished host is never named");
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
        assertTrue(html.contains("<noscript>"), html);
        assertTrue(html.contains("id=\"portcullis-let-through-continue\""), html);
        assertTrue(html.contains("<script src=\"/resources/x/login/portcullis/js/portcullis-let-through.js\"></script>"), html);
        assertFalse(html.contains("<script>"), html);

        String app = NeedsStrongerTemplateTest.render(LetThrough.PAGE,
                Map.of(LetThrough.ATTRIBUTE, LetThroughPage.of(null), "url", url));
        assertTrue(app.contains("Let through — opening your app…"), app);
    }

    @Test
    void bannerInFormUnderAStockLayout() throws Exception {
        Map<String, Object> url = Map.of("loginAction", "https://auth.example.com/realms/portcullis/login-actions/required-action?execution=portcullis-let-through&client_id=a&tab_id=b",
                "resourcesPath", "/resources/x/login/portcullis");
        java.time.Instant now = java.time.Instant.parse("2026-12-22T10:00:00Z");
        ImpersonationBanner banner = ImpersonationBanner.of(new Impersonation.Info(ImpersonationFileTest.ID, "root", "checking quota",
                now.plusSeconds(600)), "alice", "https://people.example.com/impersonation/stop", now);
        Map<String, Object> attrs = new java.util.HashMap<>();
        attrs.put(LetThrough.ATTRIBUTE, LetThroughPage.of("cloud.example.org"));
        attrs.put("impersonation", banner);
        attrs.put("url", url);
        String html = NeedsStrongerTemplateTest.render(LetThrough.PAGE, attrs).replaceAll("\\s+", " ");
        assertTrue(html.contains("<main>"), html);
        assertTrue(html.contains("id=\"portcullis-impersonation-banner\""), html);
        assertTrue(html.contains("id=\"portcullis-impersonation-stop-banner\""), html);
        int bannerStart = html.indexOf("id=\"portcullis-impersonation-banner\"");
        int mainStart = html.indexOf("<main>");
        int mainEnd = html.indexOf("</main>");
        assertTrue(mainStart < bannerStart, "banner appears after <main>");
        assertTrue(bannerStart < mainEnd, "banner appears inside <main>");
    }

    @Test
    void noBannerInFormWhenTheLayoutShowedIt() throws Exception {
        Map<String, Object> url = Map.of("loginAction", "https://auth.example.com/realms/portcullis/login-actions/required-action?execution=portcullis-let-through&client_id=a&tab_id=b",
                "resourcesPath", "/resources/x/login/portcullis");
        java.time.Instant now = java.time.Instant.parse("2026-12-22T10:00:00Z");
        ImpersonationBanner banner = ImpersonationBanner.of(new Impersonation.Info(ImpersonationFileTest.ID, "root", "checking quota",
                now.plusSeconds(600)), "alice", "https://people.example.com/impersonation/stop", now);
        String layoutWithBanner = "<#macro registrationLayout displayMessage=true>"
                + "<#global portcullisBannerShown=true>"
                + "<h1><#nested \"header\"></h1><main><#nested \"form\"></main></#macro>";
        Map<String, Object> attrs = new java.util.HashMap<>();
        attrs.put(LetThrough.ATTRIBUTE, LetThroughPage.of("cloud.example.org"));
        attrs.put("impersonation", banner);
        attrs.put("url", url);
        String html = NeedsStrongerTemplateTest.render(LetThrough.PAGE, attrs, layoutWithBanner)
                .replaceAll("\\s+", " ");
        assertFalse(html.contains("id=\"portcullis-impersonation-banner\""), "no banner inside <main> when the layout showed it: " + html);
        assertFalse(html.contains("id=\"portcullis-impersonation-stop-banner\""), html);
    }

    @Test
    void keepsEveryHook() throws Exception {
        Map<String, Object> url = Map.of("loginAction", "https://auth.example.com/realms/portcullis/login-actions/required-action?execution=portcullis-let-through&client_id=a&tab_id=b",
                "resourcesPath", "/resources/x/login/portcullis");
        String html = NeedsStrongerTemplateTest.render(LetThrough.PAGE,
                Map.of(LetThrough.ATTRIBUTE, LetThroughPage.of("cloud.example.org"), "url", url)).replaceAll("\\s+", " ");
        assertTrue(html.contains("id=\"portcullis-let-through\""), html);
        assertTrue(html.contains("class=\"portcullis-let-through\""), html);
        assertTrue(html.contains("id=\"portcullis-let-through-text\""), html);
        assertTrue(html.contains("class=\"pc-let portcullis-let-through-text\""), html);
        assertTrue(html.contains("id=\"portcullis-let-through-form\""), html);
        assertTrue(html.contains("action=\"https://auth.example.com/realms/portcullis/login-actions/required-action?execution=portcullis-let-through&amp;client_id=a&amp;tab_id=b\""), html);
    }
}
