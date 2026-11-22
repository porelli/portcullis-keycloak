package eu.portcullis.signin;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.function.Function;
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

    private static final Pattern HOST = Pattern.compile("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*");

    /** The forward-auth client (core's oauth2-proxy on {@code auth.<domain>}). */
    static final String FORWARD_AUTH_CLIENT = "portcullis-forward-auth";

    private final Supplier<SigninConfig> config;
    /** The environment (the process's; a test gives its own). */
    private final Function<String, String> env;

    LetThrough() {
        this(SigninConfig::current, System::getenv);
    }

    LetThrough(Supplier<SigninConfig> config) {
        this(config, System::getenv);
    }

    LetThrough(Supplier<SigninConfig> config, Function<String, String> env) {
        this.config = config;
        this.env = env;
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
        String clientId = a.getClient() == null ? null : a.getClient().getClientId();
        LetThroughPage page = LetThroughPage.of(host(clientId, a.getRedirectUri(), a.getClientNote(OIDCLoginProtocol.STATE_PARAM),
                config.get(), domain(env)));
        c.challenge(c.form().setAttribute(ATTRIBUTE, page).createForm(PAGE));
    }

    @Override
    public void processAction(RequiredActionContext c) {
        History.reapply(c);
        c.success();
    }

    /**
     * The host the page names, lower case, or null (the page then says "your
     * app"; contract §8.1 "Let through"):
     * <ul>
     * <li>the main forward-auth callback — client {@link #FORWARD_AUTH_CLIENT}
     * and the {@code redirect_uri} host exactly {@code auth.<domain>}: the
     * app's host from oauth2-proxy's {@code state} ({@code <nonce>:<url>},
     * {@link #appUrl}) when it is {@code <domain>} or under it and one of the
     * Hub's published {@code app_hosts}; anything else null — a crafted state
     * never names a host the Hub doesn't publish, and {@code auth.<domain>}
     * itself is never shown;</li>
     * <li>every other request (an extra-domain callback, another client's
     * own {@code /oauth2/callback}, a native-OIDC app): the {@code
     * redirect_uri}'s host, which Keycloak validated against the client;
     * the state is never read;</li>
     * <li>client {@link #FORWARD_AUTH_CLIENT} without a usable domain: null
     * (fails closed to "your app").</li>
     * </ul>
     * Only a plain DNS name of at most 253 characters is shown: no port, no
     * IP literal, nothing else.
     */
    static String host(String clientId, String redirectUri, String state, SigninConfig cfg, String domain) {
        URI r = parse(redirectUri);
        if (r == null || r.getHost() == null) {
            return null;
        }
        String h = r.getHost().toLowerCase(Locale.ROOT);
        if (FORWARD_AUTH_CLIENT.equals(clientId)) {
            if (domain == null) {
                // No usable PORTCULLIS_PORTAL_URL: the main callback can't be told
                // from an extra-domain one, so the forward-auth page names nothing.
                return null;
            }
            if (h.equals("auth." + domain)) {
                return publishedApp(state, cfg, domain);
            }
        }
        return safe(h);
    }

    /** The app host in oauth2-proxy's state, when published under domain; else null. */
    private static String publishedApp(String state, SigninConfig cfg, String domain) {
        if (state == null || cfg == null) {
            return null;
        }
        int colon = state.indexOf(':');
        String raw = colon < 0 ? null : appUrl(state.substring(colon + 1));
        URI app = parse(raw);
        if (app == null || app.getHost() == null
                || !("https".equalsIgnoreCase(app.getScheme()) || "http".equalsIgnoreCase(app.getScheme()))) {
            return null;
        }
        String ah = safe(app.getHost().toLowerCase(Locale.ROOT));
        if (ah == null || !(ah.equals(domain) || ah.endsWith("." + domain)) || ah.equals("auth." + domain)
                || !cfg.appHost(ah)) {
            return null;
        }
        return ah;
    }

    private static String safe(String h) {
        return h.length() <= 253 && HOST.matcher(h).matches() ? h : null;
    }

    /**
     * The Portcullis domain: the host of the Keycloak env {@code
     * PORTCULLIS_PORTAL_URL} (core: {@code https://<domain>/}), lower case;
     * null when it is unset or not an http(s) URL with a plain host.
     */
    static String domain(Function<String, String> env) {
        String v;
        try {
            v = env.apply(ImpersonationResource.PORTAL_URL_ENV);
        } catch (RuntimeException e) {
            return null;
        }
        URI u = v == null ? null : parse(v.trim());
        if (u == null || u.getHost() == null || u.getRawUserInfo() != null
                || !("https".equals(u.getScheme()) || "http".equals(u.getScheme()))) {
            return null;
        }
        return safe(u.getHost().toLowerCase(Locale.ROOT));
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
