package eu.portcullis.signin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.models.utils.ReadOnlyUserModelDelegate;
import org.keycloak.models.utils.StorageUnavailableUserModelDelegate;
import org.keycloak.protocol.oidc.grants.OAuth2GrantType;
import org.keycloak.protocol.oidc.refresh.RefreshTokenContext;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider;
import org.keycloak.representations.RefreshToken;
import org.keycloak.util.TokenUtil;

/**
 * The user directory outage (contract §8.1 "The user directory
 * unavailable"): only a live session whose user Keycloak couldn't read
 * from its directory counts; a user that is gone, disabled or merely
 * read-only with the directory answering never does (the stock code then
 * refuses and signs out as before).
 */
class DirectoryOutageTest {
    static UserModel user(String name) {
        return Fake.named(name).ret("getUsername", name).ret("isEnabled", true).as(UserModel.class);
    }

    static UserModel unreadable(String name) {
        return new StorageUnavailableUserModelDelegate(user(name), m -> new org.keycloak.storage.ReadOnlyException(m));
    }

    static UserSessionModel session(String id, UserModel u) {
        return Fake.named("us-" + id).ret("getId", id).ret("getUser", u).as(UserSessionModel.class);
    }

    @Test
    void onlyKeycloaksStorageUnavailableUserCounts() {
        assertTrue(DirectoryOutage.unavailable(unreadable("alice")));
        assertFalse(DirectoryOutage.unavailable(user("alice")), "a readable user");
        assertFalse(DirectoryOutage.unavailable(new ReadOnlyUserModelDelegate(user("bob"), false)),
                "disabled with the directory answering (or a disabled provider): the stock refusal");
        assertFalse(DirectoryOutage.unavailable(null), "a user gone (deleted in LLDAP): the stock refusal");
    }

    @Test
    void aLiveSessionOfAnUnreadableUser() {
        assertTrue(DirectoryOutage.session(session("s1", unreadable("alice")), s -> true));
        assertFalse(DirectoryOutage.session(session("s1", unreadable("alice")), s -> false),
                "an expired session is Keycloak's to end, outage or not");
        assertFalse(DirectoryOutage.session(session("s2", user("alice")), s -> true), "the directory answers");
        assertFalse(DirectoryOutage.session(session("s3", null), s -> true), "the user is gone");
        assertFalse(DirectoryOutage.session(session("s4", new ReadOnlyUserModelDelegate(user("bob"), false)), s -> true),
                "disabled");
        assertFalse(DirectoryOutage.session(null, s -> true), "no session");
        // HA final review (small repos): a browser logout sets LOGGING_OUT
        // before it expires the SSO cookies and removes the session only
        // after (AuthenticationManager.browserLogout / finishBrowserLogout,
        // 26.8.1's bytecode): a session being logged out is no outage, so
        // its cookie is expired as stock.
        for (UserSessionModel.State st : new UserSessionModel.State[] {UserSessionModel.State.LOGGING_OUT,
                UserSessionModel.State.LOGGED_OUT, UserSessionModel.State.LOGGED_OUT_UNCONFIRMED}) {
            UserSessionModel us = Fake.named("us-out").ret("getId", "s5").ret("getUser", unreadable("alice")).ret("getState", st)
                    .as(UserSessionModel.class);
            assertFalse(DirectoryOutage.session(us, s -> true), "a session " + st + ": its cookie goes");
        }
        assertTrue(DirectoryOutage.session(Fake.named("us-in").ret("getId", "s6").ret("getUser", unreadable("alice"))
                .ret("getState", UserSessionModel.State.LOGGED_IN).as(UserSessionModel.class), s -> true), "a signed-in session");
        // Final review M1: Keycloak's own isSessionValid on an offline
        // session started 2 days ago, refreshed an hour ago — past the
        // online limits (10 h max, 30 min idle), within the offline ones
        // (60 d max, 30 d idle): valid; the same session online: not.
        if (org.keycloak.common.Profile.getInstance() == null) {
            org.keycloak.common.Profile.defaults(); // isSessionValid reads the feature flags
        }
        int now = (int) (org.keycloak.common.util.Time.currentTimeMillis() / 1000);
        java.util.function.BiFunction<Boolean, String, UserSessionModel> us = (offline, id) -> Fake.named("us-" + id)
                .ret("getId", id).ret("getUser", unreadable("alice")).ret("isOffline", offline).ret("isRememberMe", false)
                .ret("getStarted", now - 2 * 86400).ret("getLastSessionRefresh", now - 3600).as(UserSessionModel.class);
        RealmModel realm = Fake.named("realm").ret("isRememberMe", false)
                .ret("getSsoSessionMaxLifespan", 36000).ret("getSsoSessionIdleTimeout", 1800)
                .ret("getOfflineSessionIdleTimeout", 30 * 86400).ret("getOfflineSessionMaxLifespan", 60 * 86400)
                .ret("isOfflineSessionMaxLifespanEnabled", true)
                .ret("getClientSessionMaxLifespan", 0).ret("getClientSessionIdleTimeout", 0)
                .ret("getClientOfflineSessionMaxLifespan", 0).ret("getClientOfflineSessionIdleTimeout", 0)
                .ret("getSsoSessionMaxLifespanRememberMe", 0).ret("getSsoSessionIdleTimeoutRememberMe", 0)
                .as(RealmModel.class);
        assertTrue(DirectoryOutage.session(realm, us.apply(true, "off")), "an offline session within the offline limits: in the outage");
        assertFalse(DirectoryOutage.session(realm, us.apply(false, "on")), "the same ages online: expired (stock)");
    }

    @Test
    void noOrUnreadableIdentityCookieIsNoOutage() {
        for (String raw : new String[] {null, "", "not-a-jwt", "e30.e30.e30"}) {
            org.keycloak.cookie.CookieProvider cookies = Fake.named("cookies").ret("get", raw).as(org.keycloak.cookie.CookieProvider.class);
            Fake s = Fake.named("session").on("getProvider", a -> a[0] == org.keycloak.cookie.CookieProvider.class ? cookies : null);
            KeycloakSession ks = s.as(KeycloakSession.class);
            assertFalse(DirectoryOutage.cookie(ks, Fake.named("realm").as(RealmModel.class)), "cookie " + raw);
            assertFalse(s.called("sessions"), "no session looked up for cookie " + raw);
        }
    }

    @Test
    void refreshAnswerIsRetryableNeverFinal() {
        Map<String, String> body = DirectoryOutage.refreshBody();
        assertEquals("temporarily_unavailable", body.get("error"));
        // oauth2-proxy (7.15 isFatalRefreshError) clears its session when the
        // error text contains invalid_grant or invalid_client anywhere.
        String all = body.toString();
        assertFalse(all.contains("invalid_grant") || all.contains("invalid_client"), all);
    }

    // ── the refresh path ──

    static RefreshToken token(String type, String sid) {
        RefreshToken t = new RefreshToken(new org.keycloak.representations.AccessToken(), null, null);
        t.type(type);
        t.setSessionId(sid);
        return t;
    }

    static KeycloakSession keycloak(RealmModel realm, Map<String, UserSessionModel> online) {
        return keycloak(realm, online, null);
    }

    static KeycloakSession keycloak(RealmModel realm, Map<String, UserSessionModel> online, RefreshTokenProvider stock) {
        KeycloakContext ctx = Fake.named("ctx").ret("getRealm", realm).as(KeycloakContext.class);
        UserSessionProvider sessions = Fake.named("sessions").on("getUserSession", a -> online.get((String) a[1])).as(UserSessionProvider.class);
        return Fake.named("session").ret("getContext", ctx).ret("sessions", sessions)
                .on("getProvider", a -> a[0] == RefreshTokenProvider.class && "default".equals(a.length > 1 ? a[1] : null) ? stock : null)
                .as(KeycloakSession.class);
    }

    /**
     * Security review: revocation (and its lock, and issuance) is always
     * Keycloak's default provider's, also while this provider takes the
     * session's refreshes — never a no-op; without the default provider it
     * fails loudly.
     */
    @Test
    void revocationIsKeycloaksEvenDuringAnOutage() throws Exception {
        Fake stockFake = Fake.named("default");
        RefreshTokenProvider stock = stockFake.as(RefreshTokenProvider.class);
        UserSessionModel us = session("down", unreadable("alice"));
        DirectoryOutageRefresh p = new DirectoryOutageRefresh(keycloak(Fake.named("realm").as(RealmModel.class), Map.of("down", us), stock),
                (r, s) -> DirectoryOutage.session(s, x -> true));
        RefreshToken t = token(TokenUtil.TOKEN_TYPE_REFRESH, "down");
        assertTrue(p.supports(ctx(t, null)), "the outage: this provider takes the refresh");
        UserModel u = user("alice");
        org.keycloak.models.ClientModel c = Fake.named("client").as(org.keycloak.models.ClientModel.class);
        EventBuilder ev = new Flow().event;
        p.lockForRevocation(t);
        p.revokeToken(t, u, c, ev);
        assertEquals(1, stockFake.calls("lockForRevocation").size());
        assertSame(t, stockFake.calls("lockForRevocation").get(0)[0]);
        assertEquals(1, stockFake.calls("revokeToken").size(), "Keycloak's own revocation ran");
        Object[] args = stockFake.calls("revokeToken").get(0);
        assertSame(t, args[0]);
        assertSame(u, args[1]);
        assertSame(c, args[2]);
        assertSame(ev, args[3]);
        p.generateRefreshToken(null);
        assertEquals(1, stockFake.calls("generateRefreshToken").size(), "issuance, if ever asked: Keycloak's own");

        DirectoryOutageRefresh none = new DirectoryOutageRefresh(keycloak(Fake.named("realm").as(RealmModel.class), Map.of(), null),
                (r, s) -> true);
        assertThrows(IllegalStateException.class, () -> none.revokeToken(t, u, c, ev), "no default provider: loud, never a no-op");
        assertThrows(IllegalStateException.class, () -> none.lockForRevocation(t));
    }

    static RefreshTokenContext ctx(RefreshToken t, EventBuilder event) {
        OAuth2GrantType.Context gc = event == null ? null
                : new OAuth2GrantType.Context(keycloak(Fake.named("realm").as(RealmModel.class), Map.of()), null, null,
                        new jakarta.ws.rs.core.MultivaluedHashMap<>(), event, null, null);
        return new RefreshTokenContext(t, gc, null, null, null, null);
    }

    @Test
    void refreshTakenOnlyDuringAnOutage() {
        RealmModel realm = Fake.named("realm").as(RealmModel.class);
        Map<String, UserSessionModel> online = Map.of(
                "down", session("down", unreadable("alice")),
                "up", session("up", user("alice")),
                "gone", session("gone", null));
        DirectoryOutageRefresh p = new DirectoryOutageRefresh(keycloak(realm, online),
                (r, us) -> DirectoryOutage.session(us, s -> true));
        assertTrue(p.supports(ctx(token(TokenUtil.TOKEN_TYPE_REFRESH, "down"), null)));
        assertFalse(p.supports(ctx(token(TokenUtil.TOKEN_TYPE_REFRESH, "up"), null)), "the directory answers: Keycloak's own");
        assertFalse(p.supports(ctx(token(TokenUtil.TOKEN_TYPE_REFRESH, "gone"), null)),
                "a user deleted in LLDAP: Keycloak's own (invalid_grant, signed out as before)");
        assertFalse(p.supports(ctx(token(TokenUtil.TOKEN_TYPE_REFRESH, "nobody"), null)), "no session");
        assertFalse(p.supports(ctx(token(TokenUtil.TOKEN_TYPE_REFRESH, null), null)), "no session id");
        assertFalse(p.supports(ctx(token(TokenUtil.TOKEN_TYPE_BEARER, "down"), null)), "not a refresh token");
        assertFalse(p.supports((org.keycloak.protocol.oidc.refresh.InitialRefreshTokenContext) null), "never issues");
        assertEquals("portcullis-directory-outage", p.getProviderId());
    }

    @Test
    void refreshDuringAnOutageAnswers503AndChangesNothing() {
        Flow f = new Flow();
        UserSessionModel us = session("down", unreadable("alice"));
        DirectoryOutageRefresh p = new DirectoryOutageRefresh(keycloak(Fake.named("realm").as(RealmModel.class), Map.of("down", us)),
                (r, s) -> true) {
            @Override
            protected RuntimeException refusal() {
                return new IllegalStateException("503");
            }
        };
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> p.refreshAccessToken(ctx(token(TokenUtil.TOKEN_TYPE_REFRESH, "down"), f.event)));
        assertEquals("503", e.getMessage(), "thrown past the grant, nothing issued");
        assertEquals(java.util.List.of("temporarily_unavailable"), f.eventErrors);
        assertTrue(((Fake) java.lang.reflect.Proxy.getInvocationHandler(us)).calls.stream()
                .noneMatch(c -> c.method().startsWith("set") || c.method().startsWith("remove")), "the session untouched");
    }

    @Test
    void factoryOutranksKeycloaksProviders() {
        DirectoryOutageRefreshFactory f = new DirectoryOutageRefreshFactory();
        assertEquals("portcullis-directory-outage", f.getId());
        assertTrue(f.order() > 10, "above Keycloak's default (0) and OID4VCI (10)");
        assertEquals(Map.of("portcullis", "directory-outage"), f.getOperationalInfo());
        assertSame(DirectoryOutageRefresh.class, f.create(null).getClass());
    }
}
