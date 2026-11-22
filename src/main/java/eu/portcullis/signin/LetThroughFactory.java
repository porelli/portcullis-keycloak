package eu.portcullis.signin;

import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * {@code portcullis-let-through} (contract §8.1 "Let through"): registered
 * and enabled by core (priority 1000, after every other required action);
 * it adds itself to an authentication ({@link LetThrough#evaluateTriggers}).
 */
public final class LetThroughFactory implements RequiredActionFactory {
    public static final String PROVIDER_ID = LetThrough.ID;

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return new LetThrough();
    }

    @Override
    public String getDisplayText() {
        return "Let through";
    }

    @Override
    public void init(Config.Scope config) {
        // no configuration
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
        // nothing to schedule
    }

    @Override
    public void close() {
        // nothing held
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }
}
