package eu.portcullis.signin;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.FlowStatus;
import org.keycloak.events.Details;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.protocol.oidc.refresh.RefreshTokenProvider;
import org.keycloak.representations.RefreshToken;
import org.keycloak.util.TokenUtil;

/**
 * Directory people only (contract §8.1 "Directory people only", user ruling
 * 2026-12-28): a session only for an account federated from the realm's
 * {@code lldap} LDAP provider, or a client's service account; everything
 * else — a Keycloak-local account with a directory person's username
 * included — is refused, in the flows, on refresh, and its sessions end.
 */
class DirectoryOnlyTest {
    // ── who counts ──

    @Test
    void onlyTheDirectoryAndServiceAccountsCount() {
        Flow f = new Flow();
        Flow.Person alice = f.person("u-alice", "alice");
        assertEquals(DirectoryOnly.Kind.PERSON, DirectoryOnly.of(f.realm, alice.model), "federated from lldap");
        assertEquals(Flow.DIRECTORY, DirectoryOnly.directoryId(f.realm));

        Flow.Person shadow = f.person("u-shadow", "testshadow");
        shadow.fake.ret("getFederationLink", null);
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, shadow.model), "a Keycloak-local account");

        shadow.fake.ret("getFederationLink", "ldap-other");
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, shadow.model), "linked to another provider");

        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, null), "no account");
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(null, alice.model), "no realm");
    }

    @Test
    void serviceAccountsOfALiveClientWithServiceAccountsOn() {
        Flow f = new Flow();
        Flow.Person sa = f.person("u-sa", "service-account-portcullis-enroll");
        sa.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-enroll");
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, sa.model), "the client is gone");

        Fake client = Fake.named("portcullis-enroll").ret("isServiceAccountsEnabled", false);
        f.clients.put("c-enroll", client.as(ClientModel.class));
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, sa.model), "service accounts switched off on the client");

        client.ret("isServiceAccountsEnabled", true);
        assertEquals(DirectoryOnly.Kind.SERVICE_ACCOUNT, DirectoryOnly.of(f.realm, sa.model));

        sa.fake.ret("getFederationLink", "ldap-other");
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, sa.model),
                "a federation link decides first: only the directory's counts");
    }

    @Test
    void theDirectoryIsExactlyOneLdapProviderNamedLldap() {
        Flow f = new Flow();
        Flow.Person alice = f.person("u-alice", "alice");
        f.directories.clear();
        assertNull(DirectoryOnly.directoryId(f.realm));
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, alice.model), "no directory: nobody (fail closed)");

        f.directories.add(Flow.component(Flow.DIRECTORY, "lldap", "kerberos"));
        assertNull(DirectoryOnly.directoryId(f.realm), "named lldap but not an LDAP provider");

        f.directories.clear();
        f.directories.add(Flow.component(Flow.DIRECTORY, "other-ldap", "ldap"));
        assertNull(DirectoryOnly.directoryId(f.realm), "an LDAP provider with another name");

        f.directories.clear();
        f.directories.add(Flow.component(Flow.DIRECTORY, "lldap", "ldap"));
        f.directories.add(Flow.component("ldap-second", "lldap", "ldap"));
        assertNull(DirectoryOnly.directoryId(f.realm), "two of them: neither");
        assertEquals(DirectoryOnly.Kind.REFUSED, DirectoryOnly.of(f.realm, alice.model));
    }

    @Test
    void onlyThePortcullisRealmIsGuardedRealmWide() {
        assertTrue(DirectoryOnly.guarded(new Flow().realm));
        assertFalse(DirectoryOnly.guarded(Fake.named("master").ret("getName", "master").as(RealmModel.class)), "never master");
        assertFalse(DirectoryOnly.guarded(null));
    }

    // ── the flow step ──

    static Flow.Person shadow(Flow f) {
        Flow.Person p = f.person("u-shadow", "testshadow");
        p.fake.ret("getFederationLink", null);
        return p;
    }

    @Test
    void aDirectoryPersonPasses() {
        Flow f = new Flow();
        f.user = f.person("u-alice", "alice").model;
        new DirectoryOnlyAuthenticator().authenticate(f.context);
        assertEquals(FlowStatus.SUCCESS, f.status);
        assertTrue(f.eventErrors.isEmpty());
    }

    @Test
    void aLiveServiceAccountIsRefusedByEverySignInFlow() {
        // Persons only (as the impersonation start): client credentials runs
        // no flow, so a service account reaching one is refused.
        Flow f = new Flow();
        Flow.Person sa = f.person("u-sa", "service-account-portcullis-enroll");
        sa.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-enroll");
        f.clients.put("c-enroll", Fake.named("enroll").ret("isServiceAccountsEnabled", true).as(ClientModel.class));
        assertEquals(DirectoryOnly.Kind.SERVICE_ACCOUNT, DirectoryOnly.of(f.realm, sa.model));
        f.user = sa.model;
        new DirectoryOnlyAuthenticator().authenticate(f.context);
        assertEquals(FlowStatus.FORCE_CHALLENGE, f.status, "the step");
        assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors);

        Flow g = new Flow();
        Flow.Person sa2 = g.person("u-sa", "service-account-portcullis-enroll");
        sa2.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-enroll");
        g.clients.put("c-enroll", Fake.named("enroll").ret("isServiceAccountsEnabled", true).as(ClientModel.class));
        g.user = sa2.model;
        SigninConfig cfg = Configs.plain();
        new TemplateAuthenticator(() -> cfg, n -> null, () -> ImpersonationFile.DENY, java.time.Instant::now, ImpersonationGuard.KEYCLOAK)
                .authenticate(g.context);
        assertEquals(FlowStatus.FORCE_CHALLENGE, g.status, "the template");
        assertEquals(List.of(DirectoryOnly.ERROR), g.eventErrors);
    }

    @Test
    void aKeycloakLocalShadowIsRefusedWithThePageAndTheEvent() {
        Flow f = new Flow();
        f.person("u-alice", "alice");
        f.user = shadow(f).model;
        new DirectoryOnlyAuthenticator().authenticate(f.context);
        assertEquals(FlowStatus.FORCE_CHALLENGE, f.status, "the flow stops here");
        assertFalse(f.countedByBruteForce(), "a challenge: no brute-force count");
        assertEquals("error", f.page);
        assertEquals(jakarta.ws.rs.core.Response.Status.FORBIDDEN, f.errorStatus);
        assertEquals(List.of(DirectoryOnly.MESSAGE), f.formErrors);
        assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors, "LOGIN_ERROR not_in_directory");
        assertEquals("testshadow", f.errorDetails.get(0).get(Details.USERNAME));
        assertEquals(DirectoryOnly.DESCRIPTION, f.errorDetails.get(0).get(Details.REASON));
        assertEquals(List.of(org.keycloak.events.EventType.LOGIN), f.eventTypes, "a LOGIN_ERROR");
    }

    @Test
    void aSetupLinkOrResetRefusalIsStillALoginError() {
        // A setup link's broker flows (IDENTITY_PROVIDER_*) and reset credentials
        // (RESET_PASSWORD) aren't stored by the realm: the refusal is a LOGIN_ERROR.
        for (org.keycloak.events.EventType t : List.of(org.keycloak.events.EventType.IDENTITY_PROVIDER_FIRST_LOGIN,
                org.keycloak.events.EventType.IDENTITY_PROVIDER_POST_LOGIN, org.keycloak.events.EventType.RESET_PASSWORD)) {
            Flow f = new Flow();
            f.user = shadow(f).model;
            f.event.event(t);
            new DirectoryOnlyAuthenticator().authenticate(f.context);
            assertEquals(FlowStatus.FORCE_CHALLENGE, f.status, t.name());
            assertEquals(List.of(org.keycloak.events.EventType.LOGIN), f.eventTypes, t.name());
            assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors, t.name());
        }
    }

    @Test
    void aPostNeverGetsARefusedAccountThrough() {
        Flow f = new Flow();
        f.user = shadow(f).model;
        new DirectoryOnlyAuthenticator().action(f.context);
        assertEquals(FlowStatus.FORCE_CHALLENGE, f.status);
        assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors);
    }

    @Test
    void noAccountIsRefused() {
        Flow f = new Flow();
        DirectoryOnlyAuthenticator a = new DirectoryOnlyAuthenticator();
        assertFalse(a.requiresUser(), "the step itself refuses a missing account, with its own page");
        a.authenticate(f.context);
        assertEquals(FlowStatus.FORCE_CHALLENGE, f.status);
        assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors);
    }

    @Test
    void aBrokenRealmRefusesEveryone() {
        Flow f = new Flow();
        f.user = f.person("u-alice", "alice").model;
        f.directories.clear();
        new DirectoryOnlyAuthenticator().authenticate(f.context);
        assertEquals(FlowStatus.FORCE_CHALLENGE, f.status);
        assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors);
    }

    @Test
    void theDirectGrantIsToldApartByTheRealmBinding() {
        Flow f = new Flow();
        assertFalse(DirectoryOnly.directGrant(f.context), "no binding");
        AuthenticationFlowModel grant = new AuthenticationFlowModel();
        grant.setId("flow-grant");
        f.directGrantFlow = grant;
        assertFalse(DirectoryOnly.directGrant(f.context), "the browser flow");
        AuthenticationFlowModel top = new AuthenticationFlowModel();
        top.setId("flow-grant");
        f.top = top;
        assertTrue(DirectoryOnly.directGrant(f.context));
        assertEquals(Map.of("error", "invalid_grant", "error_description", "This account isn't in the directory; ask your administrator"),
                DirectoryOnly.grantBody(), "the token endpoint's OAuth error");
    }

    @Test
    void theTemplateRefusesTooWhenAFlowLostTheStep() {
        Flow f = new Flow();
        f.user = shadow(f).model;
        SigninConfig cfg = Configs.plain();
        new TemplateAuthenticator(() -> cfg, n -> null, () -> ImpersonationFile.DENY, java.time.Instant::now, ImpersonationGuard.KEYCLOAK)
                .authenticate(f.context);
        assertEquals(FlowStatus.FORCE_CHALLENGE, f.status);
        assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors);
        assertEquals(List.of(DirectoryOnly.MESSAGE), f.formErrors);
    }

    @Test
    void factoryIsRequiredOnly() {
        DirectoryOnlyAuthenticatorFactory f = new DirectoryOnlyAuthenticatorFactory();
        assertEquals("portcullis-directory-only", f.getId());
        assertArrayEquals(new AuthenticationExecutionModel.Requirement[] {AuthenticationExecutionModel.Requirement.REQUIRED},
                f.getRequirementChoices(), "an ALTERNATIVE or DISABLED check would check nothing");
        assertFalse(f.isUserSetupAllowed());
        assertFalse(f.isConfigurable());
        assertSame(DirectoryOnlyAuthenticator.class, f.create(null).getClass());
    }

    @Test
    void theMessageReadsAsTheRuling() throws Exception {
        Properties p = new Properties();
        try (var r = Files.newBufferedReader(Path.of("src/main/resources/theme-resources/messages/messages_en.properties"),
                StandardCharsets.UTF_8)) {
            p.load(r);
        }
        assertEquals("This account isn''t in the directory; ask your administrator.", p.getProperty(DirectoryOnly.MESSAGE),
                "MessageFormat: '' is one apostrophe");
    }

    // ── the refresh path ──

    static UserSessionModel session(String id, UserModel user) {
        return Fake.named("session " + id).ret("getId", id).ret("getUser", user).as(UserSessionModel.class);
    }

    static KeycloakSession keycloak(RealmModel realm, Map<String, UserSessionModel> online, RefreshTokenProvider stock) {
        KeycloakContext ctx = Fake.named("ctx").ret("getRealm", realm).as(KeycloakContext.class);
        UserSessionProvider sessions = Fake.named("sessions").on("getUserSession", a -> online.get((String) a[1])).as(UserSessionProvider.class);
        return Fake.named("session").ret("getContext", ctx).ret("sessions", sessions)
                .on("getProvider", a -> a[0] == RefreshTokenProvider.class && "default".equals(a.length > 1 ? a[1] : null) ? stock : null)
                .as(KeycloakSession.class);
    }

    @Test
    void refreshOfARefusedAccountIsTaken() {
        Flow f = new Flow();
        Flow.Person alice = f.person("u-alice", "alice");
        Flow.Person sa = f.person("u-sa", "service-account-x");
        sa.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-x");
        f.clients.put("c-x", Fake.named("x").ret("isServiceAccountsEnabled", true).as(ClientModel.class));
        Map<String, UserSessionModel> online = Map.of(
                "shadow", session("shadow", shadow(f).model),
                "alice", session("alice", alice.model),
                "sa", session("sa", sa.model));
        DirectoryOnlyRefresh p = new DirectoryOnlyRefresh(keycloak(f.realm, online, null));
        assertTrue(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "shadow"), null)));
        assertFalse(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "alice"), null)),
                "a directory person: Keycloak's own (or the outage's)");
        assertFalse(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "sa"), null)), "a service account");
        assertFalse(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "nobody"), null)),
                "no live session: Keycloak's own invalid_grant");
        assertFalse(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, null), null)));
        assertFalse(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_BEARER, "shadow"), null)));
        assertFalse(p.supports((org.keycloak.protocol.oidc.refresh.InitialRefreshTokenContext) null), "never issues");

        f.directories.clear();
        assertTrue(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "alice"), null)),
                "no directory: every person's refresh refused (fail closed)");
    }

    @Test
    void masterIsNeverTouched() {
        RealmModel master = Fake.named("master").ret("getId", "m").ret("getName", "master").as(RealmModel.class);
        UserModel admin = Fake.named("admin").ret("getUsername", "admin").as(UserModel.class);
        DirectoryOnlyRefresh p = new DirectoryOnlyRefresh(keycloak(master, Map.of("s", session("s", admin)), null));
        assertFalse(p.supports(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "s"), null)),
                "the master realm's local admin keeps its console");
    }

    @Test
    void refusedRefreshAnswersInvalidGrantWithTheEvent() {
        Flow f = new Flow();
        UserSessionModel us = session("shadow", shadow(f).model);
        DirectoryOnlyRefresh p = new DirectoryOnlyRefresh(keycloak(f.realm, Map.of("shadow", us), null)) {
            @Override
            protected RuntimeException refusal() {
                return new IllegalStateException("400");
            }
        };
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> p.refreshAccessToken(DirectoryOutageTest.ctx(DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "shadow"), f.event)));
        assertEquals("400", e.getMessage(), "thrown past the grant: nothing issued");
        assertEquals(List.of(DirectoryOnly.ERROR), f.eventErrors);
        assertEquals("testshadow", f.errorDetails.get(0).get(Details.USERNAME));
    }

    @Test
    void revocationIsKeycloaks() {
        Fake stockFake = Fake.named("default");
        RefreshTokenProvider stock = stockFake.as(RefreshTokenProvider.class);
        Flow f = new Flow();
        DirectoryOnlyRefresh p = new DirectoryOnlyRefresh(keycloak(f.realm, Map.of(), stock));
        RefreshToken t = DirectoryOutageTest.token(TokenUtil.TOKEN_TYPE_REFRESH, "s");
        p.lockForRevocation(t);
        p.revokeToken(t, null, null, f.event);
        assertEquals(1, stockFake.calls("lockForRevocation").size());
        assertEquals(1, stockFake.calls("revokeToken").size());
        DirectoryOnlyRefresh none = new DirectoryOnlyRefresh(keycloak(f.realm, Map.of(), null));
        assertThrows(IllegalStateException.class, () -> none.revokeToken(t, null, null, f.event), "never a no-op");
    }

    @Test
    void refreshFactoryRanksBelowTheOutage() {
        DirectoryOnlyRefreshFactory f = new DirectoryOnlyRefreshFactory();
        assertEquals("portcullis-directory-only", f.getId());
        assertTrue(f.order() < new DirectoryOutageRefreshFactory().order(), "a directory person in an outage gets the outage's 503");
        assertTrue(f.order() > 10, "above Keycloak's default (0) and OID4VCI (10)");
        assertEquals(Map.of("portcullis", "directory-only"), f.getOperationalInfo());
        assertSame(DirectoryOnlyRefresh.class, f.create(null).getClass());
    }

    // ── the session sweep ──

    static class Sweep implements DirectoryOnlySweep.Ops {
        final Flow f = new Flow();
        RealmModel realm = f.realm;
        final List<String> ids = new ArrayList<>();
        final Map<String, UserModel> users = new HashMap<>();
        final Map<String, List<UserSessionModel>> sessions = new HashMap<>();
        final List<String> loggedOut = new ArrayList<>();
        String askedDirectory;

        void account(UserModel u, String... sessionIds) {
            ids.add(u.getId());
            users.put(u.getId(), u);
            sessions.put(u.getId(), java.util.Arrays.stream(sessionIds).map(id -> session(id, u)).toList());
        }

        @Override
        public RealmModel realm(KeycloakSession s) {
            return realm;
        }

        /** Each query: [after, max]. */
        final List<String> queries = new ArrayList<>();

        /** The keyset query over ids (string order, as the database's). */
        @Override
        public List<String> unlinked(KeycloakSession s, RealmModel r, String directoryId, String after, int max) {
            askedDirectory = directoryId;
            queries.add(after + "," + max);
            return ids.stream().sorted().filter(id -> after == null || id.compareTo(after) > 0).limit(max).toList();
        }

        /** count Keycloak-local shadows a###, one session each. */
        void shadows(int count) {
            for (int i = 0; i < count; i++) {
                Flow.Person p = f.person(String.format("a%03d", i), String.format("shadow%03d", i));
                p.fake.ret("getFederationLink", null);
                account(p.model, "s-" + p.model.getId());
            }
        }

        @Override
        public UserModel user(KeycloakSession s, RealmModel r, String id) {
            if ("boom".equals(id)) {
                throw new IllegalStateException("boom");
            }
            return users.get(id);
        }

        @Override
        public List<UserSessionModel> sessions(KeycloakSession s, RealmModel r, UserModel u) {
            return sessions.getOrDefault(u.getId(), List.of());
        }

        @Override
        public void logOut(KeycloakSession s, RealmModel r, UserSessionModel us) {
            loggedOut.add(us.getId());
        }
    }

    @BeforeEach
    void freshCursor() {
        DirectoryOnlySweep.resetCursor();
    }

    @Test
    void sweepPagesThroughEveryAccountInOneRun() {
        // Security review: a fixed first page would never reach the accounts past it.
        Sweep w = new Sweep();
        w.shadows(25);
        new DirectoryOnlySweep(w, 4, 100).run(null);
        assertEquals(25, w.loggedOut.size(), "every account past the first page is swept too");
        assertEquals("null,4", w.queries.get(0));
        assertEquals("a003,4", w.queries.get(1), "keyset: after the last id of the page before");
        assertEquals(7, w.queries.size(), "pages until a short one");
        w.loggedOut.clear();
        w.queries.clear();
        new DirectoryOnlySweep(w, 4, 100).run(null);
        assertEquals("null,4", w.queries.get(0), "the next run starts over");
    }

    @Test
    void sweepAtItsBoundContinuesNextRunAndWraps() {
        Sweep w = new Sweep();
        w.shadows(25);
        DirectoryOnlySweep sweep = new DirectoryOnlySweep(w, 4, 10);
        sweep.run(null);
        assertEquals(10, w.loggedOut.size(), "at most the bound a run");
        assertEquals(List.of("null,4", "a003,4", "a007,2"), w.queries, "the last query asks only up to the bound");
        w.queries.clear();
        sweep.run(null);
        assertEquals(20, w.loggedOut.size(), "the next run continues after the last account reached");
        assertEquals("a009,4", w.queries.get(0));
        w.queries.clear();
        sweep.run(null);
        assertEquals(25, w.loggedOut.size(), "then the rest");
        assertEquals("a019,4", w.queries.get(0));
        w.queries.clear();
        sweep.run(null);
        assertEquals("null,4", w.queries.get(0), "then it wraps to the start");
    }

    @Test
    void aFailedListingKeepsTheCursor() {
        Sweep w = new Sweep();
        w.shadows(12);
        DirectoryOnlySweep sweep = new DirectoryOnlySweep(w, 4, 8);
        sweep.run(null);
        Sweep failing = new Sweep() {
            @Override
            public List<String> unlinked(KeycloakSession s, RealmModel r, String directoryId, String after, int max) {
                queries.add(after + "," + max);
                throw new IllegalStateException("database");
            }
        };
        new DirectoryOnlySweep(failing, 4, 8).run(null);
        assertEquals(List.of("a007,4"), failing.queries);
        w.queries.clear();
        sweep.run(null);
        assertEquals("a007,4", w.queries.get(0), "retried from where it stood");
        assertEquals(12, w.loggedOut.size());
    }

    @Test
    void sweepEndsEverySessionOfARefusedAccountOnly() {
        Sweep w = new Sweep();
        w.account(shadow(w.f).model, "s1", "s2-offline");
        Flow.Person sa = w.f.person("u-sa", "service-account-portcullis-enroll");
        sa.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-enroll");
        w.f.clients.put("c-enroll", Fake.named("enroll").ret("isServiceAccountsEnabled", true).as(ClientModel.class));
        w.account(sa.model, "s-sa");
        w.ids.add("boom");
        w.account(w.f.person("u-alice", "alice").model, "s-alice");
        new DirectoryOnlySweep(w).run(null);
        assertEquals(Flow.DIRECTORY, w.askedDirectory, "only accounts not linked to the directory are listed");
        assertEquals(List.of("s1", "s2-offline"), w.loggedOut,
                "the shadow's sessions end; a service account's and a directory person's never; one failing account stops nothing");
    }

    @Test
    void aServiceAccountWhoseClientIsGoneOrOffIsSwept() {
        // Security review: the listing never leaves out more than DirectoryOnly.of accepts.
        Sweep w = new Sweep();
        Flow.Person off = w.f.person("u-off", "service-account-off");
        off.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-off");
        w.f.clients.put("c-off", Fake.named("off").ret("isServiceAccountsEnabled", false).as(ClientModel.class));
        Flow.Person gone = w.f.person("u-gone", "service-account-gone");
        gone.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-deleted");
        Flow.Person on = w.f.person("u-on", "service-account-on");
        on.fake.ret("getFederationLink", null).ret("getServiceAccountClientLink", "c-on");
        w.f.clients.put("c-on", Fake.named("on").ret("isServiceAccountsEnabled", true).as(ClientModel.class));
        w.account(off.model, "s-off");
        w.account(gone.model, "s-gone");
        w.account(on.model, "s-on");
        new DirectoryOnlySweep(w).run(null);
        assertEquals(List.of("s-gone", "s-off"), w.loggedOut.stream().sorted().toList(),
                "service accounts off or of a deleted client are refused and swept; one that is on keeps its session");
    }

    @Test
    void sweepEndsNothingOutsidePortcullisOrWithoutADirectory() {
        Sweep w = new Sweep();
        w.account(shadow(w.f).model, "s1");
        w.realm = Fake.named("master").ret("getName", "master").as(RealmModel.class);
        new DirectoryOnlySweep(w).run(null);
        assertTrue(w.loggedOut.isEmpty(), "master is never touched");

        Sweep broken = new Sweep();
        broken.account(shadow(broken.f).model, "s1");
        broken.f.directories.clear();
        new DirectoryOnlySweep(broken).run(null);
        assertTrue(broken.loggedOut.isEmpty(), "a realm without its directory: nobody signs in or refreshes; nothing walked");
        assertNull(broken.askedDirectory);
    }

    @Test
    void sweepIsScheduledEvery30s() {
        assertEquals("portcullis-directory-sweep", new DirectoryOnlySweepFactory().getId());
        assertEquals(30_000, DirectoryOnlySweep.INTERVAL_MS);
        assertEquals("portcullis-directory-sweep", new DirectoryOnlySweep().getTaskName());
    }
}
