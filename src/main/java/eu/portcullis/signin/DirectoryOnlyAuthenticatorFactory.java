package eu.portcullis.signin;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

/** {@code portcullis-directory-only}: see {@link DirectoryOnlyAuthenticator}. */
public final class DirectoryOnlyAuthenticatorFactory implements AuthenticatorFactory {
    public static final String PROVIDER_ID = "portcullis-directory-only";

    private static final DirectoryOnlyAuthenticator SINGLETON = new DirectoryOnlyAuthenticator();

    /** REQUIRED only: an ALTERNATIVE or DISABLED check would check nothing. */
    private static final AuthenticationExecutionModel.Requirement[] REQUIREMENTS = {
        AuthenticationExecutionModel.Requirement.REQUIRED
    };

    @Override
    public Authenticator create(KeycloakSession session) {
        return SINGLETON;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "Portcullis directory people only";
    }

    @Override
    public String getHelpText() {
        return "Refuses every account that isn't in the directory (the realm's LDAP provider " + DirectoryOnly.PROVIDER_NAME
                + ") and isn't a service account.";
    }

    @Override
    public String getReferenceCategory() {
        return null;
    }

    @Override
    public boolean isConfigurable() {
        return false;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return REQUIREMENTS.clone();
    }

    @Override
    public boolean isUserSetupAllowed() {
        return false;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }

    @Override
    public void init(Config.Scope config) {}

    @Override
    public void postInit(KeycloakSessionFactory factory) {}

    @Override
    public void close() {}
}
