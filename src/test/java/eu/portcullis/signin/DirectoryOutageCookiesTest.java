package eu.portcullis.signin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.keycloak.cookie.CookieProvider;
import org.keycloak.cookie.CookieType;

/**
 * The cookie provider override: during a directory outage the SSO cookies
 * (identity, session) are never expired — Keycloak's checks before the flow
 * would otherwise sign the browser out for good; every other cookie and
 * every other time is the default provider's.
 */
class DirectoryOutageCookiesTest {
    private static List<Object> expired(Fake f) {
        return f.calls("expire").stream().map(a -> a[0]).toList();
    }

    @Test
    void ssoCookiesKeptDuringAnOutage() {
        Fake f = Fake.named("stock");
        AtomicInteger asked = new AtomicInteger();
        DirectoryOutageCookies c = new DirectoryOutageCookies(f.as(CookieProvider.class), () -> {
            asked.incrementAndGet();
            return true;
        });
        c.expire(CookieType.IDENTITY);
        c.expire(CookieType.SESSION);
        c.expire(CookieType.AUTH_SESSION_ID);
        c.expire(CookieType.LOGIN_HINT);
        assertEquals(List.of(CookieType.AUTH_SESSION_ID, CookieType.LOGIN_HINT), expired(f), "only the SSO cookies are kept");
        assertEquals(2, asked.get(), "asked again at each SSO-cookie expiry while it says down");
    }

    @Test
    void sessionRemovedMidRequestExpiresTheCookie() {
        // Final review M2: the outage holds at the first check, then the
        // request removes the session (a logout): the next expiry is real.
        Fake f = Fake.named("stock");
        java.util.Iterator<Boolean> answers = List.of(true, false).iterator();
        DirectoryOutageCookies c = new DirectoryOutageCookies(f.as(CookieProvider.class), answers::next);
        c.expire(CookieType.IDENTITY);
        c.expire(CookieType.SESSION);
        assertEquals(List.of(CookieType.SESSION), expired(f), "the cookie is expired once the session is gone");
    }

    @Test
    void falseRememberedUntilTheCookieChanges() {
        Fake f = Fake.named("stock");
        AtomicInteger asked = new AtomicInteger();
        java.util.Iterator<Boolean> answers = List.of(false, true).iterator();
        DirectoryOutageCookies c = new DirectoryOutageCookies(f.as(CookieProvider.class), () -> {
            asked.incrementAndGet();
            return answers.next();
        });
        c.expire(CookieType.IDENTITY);
        c.expire(CookieType.SESSION);
        assertEquals(1, asked.get(), "a false is remembered");
        c.set(CookieType.IDENTITY, "new");
        c.expire(CookieType.IDENTITY);
        assertEquals(2, asked.get(), "asked anew once the identity cookie was set");
        assertEquals(List.of(CookieType.IDENTITY, CookieType.SESSION), expired(f), "the second identity expiry kept (the outage now holds)");
    }

    @Test
    void everythingStockOtherwise() {
        Fake f = Fake.named("stock").ret("get", "v");
        DirectoryOutageCookies c = new DirectoryOutageCookies(f.as(CookieProvider.class), () -> false);
        c.expire(CookieType.IDENTITY);
        c.expire(CookieType.SESSION);
        assertEquals(List.of(CookieType.IDENTITY, CookieType.SESSION), expired(f), "no outage: Keycloak expires them (a deleted user, a logout)");
        c.set(CookieType.IDENTITY, "x");
        c.set(CookieType.IDENTITY, "y", 5);
        assertEquals("v", c.get(CookieType.IDENTITY));
        c.close();
        assertEquals(2, f.calls("set").size());
        assertTrue(f.called("close"));
    }

    @Test
    void factoryOverridesTheDefault() {
        DirectoryOutageCookiesFactory f = new DirectoryOutageCookiesFactory();
        assertEquals("default", f.getId());
        assertTrue(f.order() > 0, "above Keycloak's default cookie provider (0)");
        assertEquals(java.util.Map.of("portcullis", "directory-outage"), f.getOperationalInfo());
    }
}
