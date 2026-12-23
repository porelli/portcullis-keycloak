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
import java.text.MessageFormat;
import java.time.Instant;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;

/**
 * portcullis-banner.ftl rendered the way Keycloak renders a login
 * form: FreeMarker 2.3.32 rules with the HTML output format (auto-escaping),
 * no new built-in classes, the banner macro rendered through a stub template.
 */
class BannerTemplateTest {
    static String render(ImpersonationBanner banner) throws Exception {
        Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
        cfg.setOutputFormat(HTMLOutputFormat.INSTANCE);
        cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
        StringTemplateLoader stub = new StringTemplateLoader();
        stub.putTemplate("test.ftl", "<#import \"portcullis-banner.ftl\" as pcb><@pcb.banner/>");
        cfg.setTemplateLoader(new MultiTemplateLoader(new TemplateLoader[] {
            stub, new ClassTemplateLoader(BannerTemplateTest.class, "/theme-resources/templates")}));
        Properties messages = new Properties();
        try (InputStream in = BannerTemplateTest.class.getResourceAsStream("/theme-resources/messages/messages_en.properties")) {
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
        Map<String, Object> model = new HashMap<>();
        if (banner != null) {
            model.put("impersonation", banner);
        }
        model.put("msg", msg);
        model.put("properties", Map.of("kcButtonPrimaryClass", "pc-btn pc-btn--primary", "kcButtonDefaultClass", "pc-btn"));
        StringWriter out = new StringWriter();
        cfg.getTemplate("test.ftl", "UTF-8").process(model, out);
        return out.toString();
    }

    @Test
    void bannerWhenImpersonating() throws Exception {
        Instant now = Instant.parse("2026-12-22T10:00:00Z");
        ImpersonationBanner banner = ImpersonationBanner.of(
                new Impersonation.Info(ImpersonationFileTest.ID, "root", "<b>\"'&", now.plusSeconds(600)),
                "alice", "https://people.example.com/impersonation/stop", now);
        String html = render(banner).replaceAll("\\s+", " ");
        assertTrue(html.contains("id=\"portcullis-impersonation-banner\""), html);
        assertTrue(html.contains("class=\"pc-imp portcullis-banner\""), html);
        assertTrue(html.contains("role=\"alert\""), html);
        assertTrue(html.contains("<svg class=\"ic\" aria-hidden=\"true\""), html);
        assertTrue(html.contains("<span class=\"sp\">"), html);
        assertTrue(html.contains("You are signed in as alice (by root) · reason \u201C&lt;b&gt;&quot;&#39;&amp;\u201D · 10 min left"), html);
        assertFalse(html.contains("<b>\"'&"), html);
        assertTrue(html.contains("id=\"portcullis-impersonation-stop-banner\""), html);
        assertTrue(html.contains("class=\"pc-btn pc-btn--sm\""), html);
        assertTrue(html.contains("href=\"https://people.example.com/impersonation/stop\""), html);
        assertTrue(html.contains(">Stop</a>"), html);
    }

    @Test
    void nothingWithoutImpersonation() throws Exception {
        String html = render(null);
        assertFalse(html.contains("portcullis-impersonation-banner"), html);
        assertFalse(html.contains("pc-imp"), html);
        assertFalse(html.contains("You are signed in as"), html);
    }
}
