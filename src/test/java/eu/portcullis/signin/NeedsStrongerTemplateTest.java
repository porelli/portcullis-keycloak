package eu.portcullis.signin;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import freemarker.cache.ClassTemplateLoader;
import freemarker.cache.MultiTemplateLoader;
import freemarker.cache.StringTemplateLoader;
import freemarker.cache.TemplateLoader;
import freemarker.core.HTMLOutputFormat;
import freemarker.core.TemplateClassResolver;
import freemarker.template.Configuration;
import freemarker.template.TemplateMethodModelEx;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.MessageFormat;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * portcullis-needs-stronger.ftl rendered the way Keycloak renders a login
 * form: FreeMarker 2.3.32 rules with the HTML output format (auto-escaping),
 * no new built-in classes, the theme's {@code template.ftl} (stubbed here:
 * its layout macro prints the sections) and {@code msg} (MessageFormat over
 * the jar's messages_en.properties).
 */
class NeedsStrongerTemplateTest {
    static String render(NeedsStronger page) throws Exception {
        return render(TemplateAuthenticator.PAGE, Map.of(TemplateAuthenticator.ATTRIBUTE, page));
    }

    /** The jar's template name rendered with these attributes (plus msg and properties). */
    static String render(String name, Map<String, Object> attributes) throws Exception {
        return render(name, attributes, "<#macro registrationLayout displayMessage=true>"
                + "<h1><#nested \"header\"></h1><main><#nested \"form\"></main></#macro>");
    }

    /** The jar's template name rendered with these attributes (plus msg and properties), with a custom template.ftl stub. */
    static String render(String name, Map<String, Object> attributes, String templateFtl) throws Exception {
        Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
        cfg.setOutputFormat(HTMLOutputFormat.INSTANCE);
        cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
        StringTemplateLoader stub = new StringTemplateLoader();
        stub.putTemplate("template.ftl", templateFtl);
        cfg.setTemplateLoader(new MultiTemplateLoader(new TemplateLoader[] {
            stub, new ClassTemplateLoader(NeedsStrongerTemplateTest.class, "/theme-resources/templates")}));
        Properties messages = new Properties();
        try (InputStream in = NeedsStrongerTemplateTest.class.getResourceAsStream("/theme-resources/messages/messages_en.properties")) {
            messages.load(new InputStreamReader(in, StandardCharsets.UTF_8));
        }
        TemplateMethodModelEx msg = args -> {
            String key = args.get(0).toString();
            String pattern = messages.getProperty(key);
            if (pattern == null) {
                throw new IllegalArgumentException("no message " + key);
            }
            Object[] params = new Object[args.size() - 1];
            for (int i = 1; i < args.size(); i++) {
                params[i - 1] = args.get(i).toString();
            }
            return new MessageFormat(pattern, Locale.ENGLISH).format(params);
        };
        Map<String, Object> model = new HashMap<>(attributes);
        model.put("msg", msg);
        model.put("properties", Map.of("kcButtonPrimaryClass", "pf-primary", "kcButtonDefaultClass", "pf-default"));
        StringWriter out = new StringWriter();
        cfg.getTemplate(name, "UTF-8").process(model, out);
        return out.toString();
    }

    private static List<Set<String>> standard() {
        return List.of(Set.of("passkey_synced"), Set.of("passkey_device"), Set.of("security_key"), Set.of("yubikey_cert"));
    }

    @Test
    void escapesValues() throws Exception {
        NeedsStronger page = NeedsStronger.of("<b>", Set.of(), standard(), Set.of(), false,
                "https://auth.example.com/realms/portcullis/account/\"><script>x</script>");
        String html = render(page);
        assertTrue(html.contains("&lt;b&gt; needs a stronger sign-in"), html);
        assertTrue(html.contains("&lt;b&gt; accepts any one of:"), html);
        assertFalse(html.contains("<b> needs"), html);
        assertFalse(html.contains("<script>"), html);
        assertTrue(html.contains("&quot;&gt;&lt;script&gt;"), html);
    }

    @Test
    void copiesTheMockup() throws Exception {
        // Mockup section 2: a password session, an app accepting a passkey or a YubiKey certificate.
        String acct = "https://auth.example.com/realms/portcullis/account/account-security/signing-in";
        NeedsStronger page = NeedsStronger.of("Gitea", Set.of("password"),
                List.of(Set.of("passkey_synced"), Set.of("yubikey_cert")), Set.of(), true, acct);
        String html = render(page).replaceAll("\\s+", " ");
        assertTrue(html.contains("Gitea needs a stronger sign-in"), html);
        assertTrue(html.contains("You signed in with a <b>password</b>. Gitea accepts any one of:"), html);
        assertTrue(html.contains("<span>a passkey <span class=\"portcullis-sub pc-sub\">— you don&#39;t have one yet</span></span></li>"), html);
        assertTrue(html.contains("<span>a YubiKey certificate</span></li>"), html);
        assertTrue(html.contains("id=\"needs-stronger\""), html);
        assertTrue(html.contains("href=\"" + acct + "\">Set up a passkey</a>"), html);
        assertTrue(html.contains(">Sign-in methods</a>"), html);
        assertTrue(html.contains("or ask your admin"), html);
        assertFalse(html.contains("Set up a security key"), html);
    }

    @Test
    void namesBothCertificates() throws Exception {
        // D34: "YubiKey certificate" and "Browser certificate"; every link is the Sign-in page.
        String signin = "https://people.example.com/signin";
        NeedsStronger page = NeedsStronger.of("Gitea", Set.of("passkey_synced"),
                List.of(Set.of("yubikey_cert"), Set.of("browser_cert")), Set.of(), false, signin);
        String html = render(page).replaceAll("\\s+", " ");
        assertTrue(html.contains("<span>a YubiKey certificate</span></li>"), html);
        assertTrue(html.contains("<span>a browser certificate</span></li>"), html);
        assertTrue(html.contains("href=\"" + signin + "\">Sign-in methods</a>"), html);
        assertTrue(html.contains("or ask your admin"), html);
        assertFalse(html.toLowerCase(Locale.ROOT).contains("mtls"), html);
        assertFalse(html.toLowerCase(Locale.ROOT).contains("client certificate"), html);
    }

    /** F26: in an impersonated session the banner, every value escaped, with Stop. */
    @Test
    void bannerWhenImpersonated() throws Exception {
        NeedsStronger page = NeedsStronger.of("Gitea", Set.of("security_key"), List.of(Set.of("yubikey_cert")), Set.of(), false,
                "https://people.example.com/signin");
        java.time.Instant now = java.time.Instant.parse("2026-11-12T14:10:00Z");
        ImpersonationBanner banner = ImpersonationBanner.of(new Impersonation.Info(ImpersonationFileTest.ID, "root", "<b>x</b>",
                now.plusSeconds(600)), "alice", "https://people.example.com/impersonation/stop", now);
        String html = render(TemplateAuthenticator.PAGE, Map.of(TemplateAuthenticator.ATTRIBUTE, page, NeedsStronger.BANNER, banner))
                .replaceAll("\\s+", " ");
        assertTrue(html.contains("You are signed in as alice (by root) · reason “&lt;b&gt;x&lt;/b&gt;” · 10 min left"), html);
        assertFalse(html.contains("<b>x</b>"), html);
        assertTrue(html.contains("href=\"https://people.example.com/impersonation/stop\">Stop</a>"), html);
        assertFalse(render(page).contains("You are signed in as"), "no banner outside an impersonation");
    }

    /** T16: the authenticator set-up link while add_stronger is on or 1.5 is no stronger than the session. */
    @Test
    void authenticatorLink() throws Exception {
        String signin = "https://people.example.com/signin";
        List<Set<String>> code = List.of(Set.of("password", "totp"));
        NeedsStronger pwd = NeedsStronger.of("Gitea", Set.of("password"), code, Set.of(), false, signin);
        assertTrue(pwd.isAskAdmin());
        assertFalse(pwd.isSetUpAuthenticator(), "a password session (1.0) can't add a code");
        assertFalse(pwd.getAlternatives().get(0).isNotSetUp());
        assertTrue(pwd.getAlternatives().get(0).isNoAuthenticator());
        String html = render(pwd).replaceAll("\\s+", " ");
        assertTrue(html.contains("<span>a password and a code from an authenticator app <span class=\"portcullis-sub pc-sub\">— you don&#39;t have an authenticator app yet</span></span></li>"), html);
        assertFalse(html.contains("portcullis-set-up-authenticator"), html);

        NeedsStronger spk = NeedsStronger.of("Gitea", Set.of("passkey_synced"), code, Set.of(), false, signin);
        assertTrue(spk.isSetUpAuthenticator());
        assertTrue(spk.isAskAdmin(), "the password is the admin's");
        String linked = render(spk).replaceAll("\\s+", " ");
        assertTrue(linked.contains("id=\"portcullis-set-up-authenticator\""), linked);
        assertTrue(linked.contains("href=\"" + signin + "\">Set up an authenticator app</a>"), linked);
        assertTrue(linked.contains("a code from an authenticator app"), linked);

        assertTrue(NeedsStronger.of("Gitea", Set.of("password"), code, Set.of(), true, signin).isSetUpAuthenticator(), "add_stronger on");
        NeedsStronger has = NeedsStronger.of("Gitea", Set.of("passkey_synced"), code, Set.of("totp"), false, signin);
        assertFalse(has.isSetUpAuthenticator(), "already set up");
        assertFalse(has.getAlternatives().get(0).isNotSetUp());
        assertFalse(has.getAlternatives().get(0).isNoAuthenticator());
        // A passkey kind missing too: the passkey's words win (as group-gate).
        NeedsStronger both = NeedsStronger.of("Gitea", Set.of("password"), List.of(Set.of("passkey_synced", "totp")), Set.of(), false, signin);
        assertTrue(both.getAlternatives().get(0).isNotSetUp());
        assertFalse(both.getAlternatives().get(0).isNoAuthenticator());
    }

    @Test
    void bannerInFormUnderAStockLayout() throws Exception {
        NeedsStronger page = NeedsStronger.of("Gitea", Set.of("password"), standard(), Set.of(), false,
                "https://people.example.com/signin");
        java.time.Instant now = java.time.Instant.parse("2026-12-22T10:00:00Z");
        ImpersonationBanner banner = ImpersonationBanner.of(new Impersonation.Info(ImpersonationFileTest.ID, "root", "checking quota",
                now.plusSeconds(600)), "alice", "https://people.example.com/impersonation/stop", now);
        String html = render(TemplateAuthenticator.PAGE, Map.of(TemplateAuthenticator.ATTRIBUTE, page, NeedsStronger.BANNER, banner))
                .replaceAll("\\s+", " ");
        assertTrue(html.contains("<main>"), html);
        assertTrue(html.contains("id=\"portcullis-impersonation-banner\""), html);
        assertTrue(html.contains("id=\"portcullis-impersonation-stop-banner\""), html);
        int bannerStart = html.indexOf("id=\"portcullis-impersonation-banner\"");
        int mainStart = html.indexOf("<main>");
        int mainEnd = html.indexOf("</main>");
        assertTrue(mainStart < bannerStart, "banner appears after <main>");
        assertTrue(bannerStart < mainEnd, "banner appears inside <main>");
        assertTrue(html.indexOf("id=\"portcullis-impersonation-banner\"")
                == html.lastIndexOf("id=\"portcullis-impersonation-banner\""), "banner appears once only");
    }

    @Test
    void noBannerInFormWhenTheLayoutShowedIt() throws Exception {
        NeedsStronger page = NeedsStronger.of("Gitea", Set.of("password"), standard(), Set.of(), false,
                "https://people.example.com/signin");
        java.time.Instant now = java.time.Instant.parse("2026-12-22T10:00:00Z");
        ImpersonationBanner banner = ImpersonationBanner.of(new Impersonation.Info(ImpersonationFileTest.ID, "root", "checking quota",
                now.plusSeconds(600)), "alice", "https://people.example.com/impersonation/stop", now);
        String layoutWithBanner = "<#macro registrationLayout displayMessage=true>"
                + "<#global portcullisBannerShown=true>"
                + "<h1><#nested \"header\"></h1><main><#nested \"form\"></main></#macro>";
        String html = render(TemplateAuthenticator.PAGE, Map.of(TemplateAuthenticator.ATTRIBUTE, page, NeedsStronger.BANNER, banner), layoutWithBanner)
                .replaceAll("\\s+", " ");
        assertFalse(html.contains("id=\"portcullis-impersonation-banner\""), "no banner inside <main> when the layout showed it: " + html);
        assertFalse(html.contains("id=\"portcullis-impersonation-stop-banner\""), html);
    }

    @Test
    void keepsEveryHook() throws Exception {
        NeedsStronger page = NeedsStronger.of("Gitea", Set.of("password"),
                List.of(Set.of("passkey_synced"), Set.of("yubikey_cert")), Set.of(), true,
                "https://people.example.com/signin");
        String html = render(page).replaceAll("\\s+", " ");
        assertTrue(html.contains("id=\"needs-stronger\""), html);
        assertTrue(html.contains("id=\"portcullis-set-up-passkey\""), html);
        assertTrue(html.contains("id=\"portcullis-sign-in-methods\""), html);
    }

    @Test
    void neverUnescapes() throws Exception {
        String ftl = Files.readString(Path.of("src/main/resources/theme-resources/templates", TemplateAuthenticator.PAGE));
        assertFalse(ftl.contains("?no_esc"));
        assertFalse(ftl.contains("?html"));
        assertFalse(ftl.contains("noautoesc"));
    }
}
