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
 * stores without a link to the directory — service accounts included: the
 * query never excludes more than {@link DirectoryOnly#of} accepts, which
 * decides each one (a service account whose client is gone or has service
 * accounts off is refused and swept); a directory person is never loaded. Each run pages
 * through all of them by id (keyset, {@link #PAGE} a page) up to
 * {@link #MAX_PER_RUN}; past that bound it logs a WARN and the next run
 * continues after the last account it reached (then wraps to the start),
 * so every account is swept within a few runs however many there are. While the realm has
 * no directory ({@link DirectoryOnly#directoryId} null: a broken realm,
 * nobody signs in or refreshes) it ends nothing and logs an ERROR each run.
 * The master realm is never touched.
 */
public final class DirectoryOnlySweep implements ScheduledTask {
    private static final Logger LOG = Logger.getLogger(DirectoryOnlySweep.class);

    public static final String TASK_NAME = "portcullis-directory-sweep";
    public static final long INTERVAL_MS = 30_000;
    /** Accounts read per query. */
    static final int PAGE = 500;
    /** At most this many accounts a run: the next run continues after the last. */
    static final int MAX_PER_RUN = 20_000;

    /**
     * Where this node's next run starts (the last id a run on this node
     * reached at its bound), null = the start. A static per node, not
     * shared: the task is cluster aware (one node runs it per interval,
     * whichever takes the lock), and each node keeps its own cursor, so a
     * run continues where the last run <em>on that node</em> stopped. Every
     * node that runs walks every account in turn; nodes taking turns only
     * repeat work (ending a refused account's sessions is idempotent). No
     * cursor in the database is needed; a restart starts over.
     */
    private static volatile String resumeAfter;

    /** Keycloak's calls (a test gives its own). */
    interface Ops {
        /** The realm the check guards, or null. */
        RealmModel realm(KeycloakSession s);

        /**
         * Ids, ascending, of the realm's stored users whose federation link
         * isn't directoryId (none included; service accounts too),
         * greater than after (null = from the first), at most max.
         */
        List<String> unlinked(KeycloakSession s, RealmModel r, String directoryId, String after, int max);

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
        public List<String> unlinked(KeycloakSession s, RealmModel r, String directoryId, String after, int max) {
            var q = s.getProvider(JpaConnectionProvider.class).getEntityManager()
                    .createQuery("select u.id from UserEntity u where u.realmId = :realm"
                            + " and (u.federationLink is null or u.federationLink <> :directory)"
                            + (after == null ? "" : " and u.id > :after")
                            + " order by u.id", String.class)
                    .setParameter("realm", r.getId())
                    .setParameter("directory", directoryId);
            if (after != null) {
                q.setParameter("after", after);
            }
            return q.setMaxResults(max).getResultList();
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
    private final int page;
    private final int maxPerRun;

    public DirectoryOnlySweep() {
        this(KEYCLOAK);
    }

    DirectoryOnlySweep(Ops ops) {
        this(ops, PAGE, MAX_PER_RUN);
    }

    DirectoryOnlySweep(Ops ops, int page, int maxPerRun) {
        this.ops = ops;
        this.page = page;
        this.maxPerRun = maxPerRun;
    }

    /** Tests: forget where the last run stopped. */
    static void resetCursor() {
        resumeAfter = null;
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
        String after = resumeAfter;
        int done = 0;
        while (true) {
            int want = Math.min(page, maxPerRun - done);
            List<String> ids;
            try {
                ids = ops.unlinked(s, realm, directory, after, want);
            } catch (RuntimeException e) {
                // resumeAfter kept: the next run retries from where this one started.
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
            done += ids.size();
            if (!ids.isEmpty()) {
                after = ids.get(ids.size() - 1);
            }
            if (ids.size() < want) {
                resumeAfter = null; // the end: the next run starts over
                return;
            }
            if (done >= maxPerRun) {
                resumeAfter = after;
                LOG.warnf("portcullis: the directory sweep checked %d accounts that aren't in the directory this run (its bound); the next run continues after them",
                        done);
                return;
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
