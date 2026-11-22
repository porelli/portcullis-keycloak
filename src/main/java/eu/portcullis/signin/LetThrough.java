package eu.portcullis.signin;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.Constants;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * {@code portcullis-let-through} (contract §8.1 "Let through"): the sign-in
 * flow's last page, "Let through — opening &lt;host&gt;…", shown once after a
 * real interactive sign-in; the theme's gate rises on it and the page's
 * script ({@code js/portcullis-let-through.js}) posts its empty form back
 * after the rise (at once with reduced motion; a {@code <noscript>} Continue
 * button without scripts). The post completes this required action, and
 * Keycloak goes on exactly as it would have without it: the next required
 * action, or the redirect with the code to the authorization request's
 * validated {@code redirect_uri}. Nothing here touches the redirect, the code
 * or any check: the page only delays the continuation.
 *
 * <ul>
 * <li>{@link #evaluateTriggers}: added to the authentication session (never
 * to the person) only when {@link #interactive}: a sign-in method ran in
 * this authentication ({@link TemplateAuthenticator#ranMethods}: a
 * certificate, a passkey, a password or a code — never the SSO cookie alone,
 * so never on SSO reuse or a silent {@code prompt=none}), not an
 * application-initiated action ({@code kc_action}, nor after one ran:
 * {@code kc_action_status}), not an action-token flow
 * that ends on Keycloak's info page, with a {@code redirect_uri}; and at most
 * once per authentication ({@link #DONE_NOTE}). Its priority puts it after
 * every other required action (core's realm: 1000).</li>
 * <li>{@link #requiredActionChallenge}: the page, attribute {@link
 * #ATTRIBUTE} = {@link LetThroughPage} (the host only, auto-escaped); not
 * interactive (an administrator added it to a person by hand): {@code
 * success()} silently.</li>
 * <li>{@link #processAction}: {@link History#reapply} and {@code success()}.</li>
 * </ul>
 * It isn't an application-initiated action ({@code initiatedActionSupport}
 * stays {@code NOT_SUPPORTED}).
 */
final class LetThrough implements RequiredActionProvider {
    static final String ID = "portcullis-let-through";
    static final String PAGE = "portcullis-let-through.ftl";
    static final String ATTRIBUTE = "portcullisLetThrough";
    /** Set once the page was triggered in this authentication: never added again. */
    static final String DONE_NOTE = "portcullis.letthrough.done";
    /** oauth2-proxy's callback path: its {@code state} carries the app's URL. */
    static final String PROXY_CALLBACK = "/oauth2/callback";

    private static final Pattern HOST = Pattern.compile("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*");

    private final Supplier<SigninConfig> config;

    LetThrough() {
        this(SigninConfig::current);
    }

    LetThrough(Supplier<SigninConfig> config) {
        this.config = config;
    }

    /** True when this authentication was a real interactive sign-in that goes on to an app (see the class). */
    static boolean interactive(AuthenticationSessionModel a, SigninConfig cfg) {
        if (a == null || cfg == null) {
            return false;
        }
        // An application-initiated action, also once it ran: Keycloak then drops kc_action,
        // sets kc_action_status and evaluates the triggers again.
        if (a.getClientNote(Constants.KC_ACTION) != null
                || a.getClientNote(Constants.KC_ACTION_STATUS) != null
                || a.getClientNote(Constants.KC_ACTION_EXECUTING) != null
                || a.getAuthNote(AuthenticationManager.END_AFTER_REQUIRED_ACTIONS) != null
                || a.getRedirectUri() == null) {
            return false;
        }
        return !TemplateAuthenticator.ranMethods(a, cfg).isEmpty();
    }

    @Override
    public void evaluateTriggers(RequiredActionContext c) {
        AuthenticationSessionModel a = c.getAuthenticationSession();
        if (a == null || a.getAuthNote(DONE_NOTE) != null || !interactive(a, config.get())) {
            return;
        }
        a.setAuthNote(DONE_NOTE, "true");
        a.addRequiredAction(ID);
    }

    @Override
    public void requiredActionChallenge(RequiredActionContext c) {
        AuthenticationSessionModel a = c.getAuthenticationSession();
        if (!interactive(a, config.get())) {
            History.reapply(c);
            c.success();
            return;
        }
        a.setAuthNote(DONE_NOTE, "true");
        LetThroughPage page = LetThroughPage.of(host(a.getRedirectUri(), a.getClientNote(OIDCLoginProtocol.STATE_PARAM)));
        c.challenge(c.form().setAttribute(ATTRIBUTE, page).createForm(PAGE));
    }

    @Override
    public void processAction(RequiredActionContext c) {
        History.reapply(c);
        c.success();
    }

    /**
     * The host the page names, lower case, or null (the page then says "the
     * app"): the {@code redirect_uri}'s host (Keycloak validated it against
     * the client). For oauth2-proxy's callback ({@link #PROXY_CALLBACK}: the
     * forward-auth client's {@code auth.<domain>}) the app's host from its
     * {@code state} ({@code <nonce>:<url>}, the URL query-escaped or not), only when it is the callback
     * host's parent domain or under it ({@code files.example.com} for {@code
     * auth.example.com}); a relative URL (the extra-domain proxy) keeps the
     * callback's host. Only a plain DNS name of at most 253 characters is
     * shown: no port, no IP literal, nothing else.
     */
    static String host(String redirectUri, String state) {
        URI r = parse(redirectUri);
        if (r == null || r.getHost() == null) {
            return null;
        }
        String h = r.getHost().toLowerCase(Locale.ROOT);
        if (PROXY_CALLBACK.equals(r.getPath()) && state != null) {
            int colon = state.indexOf(':');
            URI app = colon < 0 ? null : parse(appUrl(state.substring(colon + 1)));
            String parent = parent(h);
            if (app != null && app.getHost() != null && parent != null
                    && ("https".equalsIgnoreCase(app.getScheme()) || "http".equalsIgnoreCase(app.getScheme()))) {
                String ah = app.getHost().toLowerCase(Locale.ROOT);
                if (ah.equals(parent) || ah.endsWith("." + parent)) {
                    h = ah;
                }
            }
        }
        return h.length() <= 253 && HOST.matcher(h).matches() ? h : null;
    }

    /**
     * oauth2-proxy's app URL as its {@code state} carries it: query-escaped
     * ({@code https%3A%2F%2Ffiles.example.com%2F}, oauth2-proxy 7.15) is
     * unescaped once; a plain URL is kept as it is.
     */
    static String appUrl(String raw) {
        String lower = raw.toLowerCase(Locale.ROOT);
        if (lower.startsWith("https%3a") || lower.startsWith("http%3a")) {
            try {
                return URLDecoder.decode(raw, StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        return raw;
    }

    /** example.com for auth.example.com; null with fewer than three labels. */
    private static String parent(String h) {
        int dot = h.indexOf('.');
        if (dot < 0 || h.indexOf('.', dot + 1) < 0) {
            return null;
        }
        return h.substring(dot + 1);
    }

    private static URI parse(String s) {
        if (s == null || s.isEmpty()) {
            return null;
        }
        try {
            return new URI(s);
        } catch (URISyntaxException e) {
            return null;
        }
    }

    @Override
    public void close() {
        // nothing held
    }
}
