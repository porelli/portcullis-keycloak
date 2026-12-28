package eu.portcullis.signin;

import java.util.List;
import java.util.stream.Stream;
import org.jboss.logging.Logger;
import org.keycloak.connections.jpa.JpaConnectionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.timer.ScheduledTask;

/**
 * {@code portcullis-directory-sweep} (contract §8.1 "Directory people
 * only"): every 30 s, in the {@code portcullis} realm, ends (backchannel
 * logout — which also tells apps that registered one — online and offline)
 * every user session of an account that isn't a directory person or a
 * service account ({@link DirectoryOnly#of}). The flows refuse such an
 * account a new session and {@code portcullis-directory-only} refuses its
 * refreshes; this ends a session made before the check existed — e.g. a
 * native-OIDC app's own session that never refreshes, or an SSO session
 * that is never reused. The accounts walked are the realm's users Keycloak
 * stores without a link to the directory (a small set: normally only the
 * service accounts); a directory person is never loaded. While the realm has
 * no directory ({@link DirectoryOnly#directoryId} null: a broken realm,
 * nobody signs in or refreshes) it ends nothing and logs an ERROR each run.
 * The master realm is never touched.
 */
public final class DirectoryOnlySweep implements ScheduledTask {
    private static final Logger LOG = Logger.getLogger(DirectoryOnlySweep.class);

    public static final String TASK_NAME = "portcullis-directory-sweep";
    public static final long INTERVAL_MS = 30_000;
    /** At most this many accounts a run (the rest next run). */
    static final int MAX_ACCOUNTS = 1000;

    /** Keycloak's calls (a test gives its own). */
    interface Ops {
        /** The realm the check guards, or null. */
        RealmModel realm(KeycloakSession s);

        /** Ids of the realm's stored users whose federation link isn't directoryId (none included), at most max. */
        List<String> unlinked(KeycloakSession s, RealmModel r, String directoryId, int max);

        UserModel user(KeycloakSession s, RealmModel r, String id);

        /** The account's online and offline user sessions. */
        List<UserSessionModel> sessions(KeycloakSession s, RealmModel r, UserModel u);

        void logOut(KeycloakSession s, RealmModel r, UserSessionModel us);
    }

    static final Ops KEYCLOAK = new Ops() {
        @Override
        public RealmModel realm(KeycloakSession s) {
            return s.realms().getRealmByName(DirectoryOnly.REALM);
        }

        @Override
        public List<String> unlinked(KeycloakSession s, RealmModel r, String directoryId, int max) {
            return s.getProvider(JpaConnectionProvider.class).getEntityManager()
                    .createQuery("select u.id from UserEntity u where u.realmId = :realm"
                            + " and (u.federationLink is null or u.federationLink <> :directory) order by u.id", String.class)
                    .setParameter("realm", r.getId())
                    .setParameter("directory", directoryId)
                    .setMaxResults(max)
                    .getResultList();
        }

        @Override
        public UserModel user(KeycloakSession s, RealmModel r, String id) {
            s.getContext().setRealm(r);
            return s.users().getUserById(r, id);
        }

        @Override
        public List<UserSessionModel> sessions(KeycloakSession s, RealmModel r, UserModel u) {
            return Stream.concat(s.sessions().getUserSessionsStream(r, u), s.sessions().getOfflineUserSessionsStream(r, u)).toList();
        }

        @Override
        public void logOut(KeycloakSession s, RealmModel r, UserSessionModel us) {
            ImpersonationExpiry.logOutAlone(s.getKeycloakSessionFactory(), r.getId(), us.getId(), us.isOffline(),
                    "a session of an account that isn't in the directory");
        }
    };

    private final Ops ops;

    public DirectoryOnlySweep() {
        this(KEYCLOAK);
    }

    DirectoryOnlySweep(Ops ops) {
        this.ops = ops;
    }

    @Override
    public String getTaskName() {
        return TASK_NAME;
    }

    @Override
    public void run(KeycloakSession s) {
        RealmModel realm = ops.realm(s);
        if (!DirectoryOnly.guarded(realm)) {
            return;
        }
        String directory = DirectoryOnly.directoryId(realm);
        if (directory == null) {
            LOG.errorf("portcullis: realm %s has no LDAP provider named %s (exactly one): nobody signs in; the directory sweep ends no session",
                    realm.getName(), DirectoryOnly.PROVIDER_NAME);
            return;
        }
        List<String> ids;
        try {
            ids = ops.unlinked(s, realm, directory, MAX_ACCOUNTS);
        } catch (RuntimeException e) {
            LOG.warnf("portcullis: the directory sweep couldn't list the accounts (%s); retried next run", e.getClass().getSimpleName());
            return;
        }
        for (String id : ids) {
            try {
                sweep(s, realm, id);
            } catch (RuntimeException e) {
                LOG.warnf("portcullis: the directory sweep of one account failed (%s); retried next run", e.getClass().getSimpleName());
            }
        }
    }

    private void sweep(KeycloakSession s, RealmModel realm, String id) {
        UserModel u = ops.user(s, realm, id);
        if (u == null || DirectoryOnly.of(realm, u) != DirectoryOnly.Kind.REFUSED) {
            return;
        }
        List<UserSessionModel> sessions = ops.sessions(s, realm, u);
        if (sessions.isEmpty()) {
            return;
        }
        for (UserSessionModel us : sessions) {
            ops.logOut(s, realm, us);
        }
        LOG.warnf("portcullis: ended %d session(s) of %s: a Keycloak account that isn't in the directory", sessions.size(), u.getUsername());
    }
}
