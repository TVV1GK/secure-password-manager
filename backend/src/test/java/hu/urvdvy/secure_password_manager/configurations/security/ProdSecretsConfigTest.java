package hu.urvdvy.secure_password_manager.configurations.security;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.env.MockEnvironment;

import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;

public class ProdSecretsConfigTest {

    private static final String PGP_SIGNING_KEY_FILE = "spm.pgp.signing-key-file";
    private static final String PGP_SIGNING_KEY_FILE_VALUE = "pgp-signing-key.asc";
    private static final String PGP_SIGNING_KEY_PASSPHRASE = "spm.pgp.signing-key-passphrase";
    private static final String FAKE_SALT_SECRET_KEY = "spm.security.fake-salt-secret-key";
    private static final String SECRET_HASH_KEY = "spm.security.secret-hash-key";
    private static final String SECRET_ENCRYPTION_KEY = "spm.security.secret-encryption-key";
    private static final String LOGIN_TIMEOUT = "spm.security.login-timeout";
    private static final String LOGIN_TIMEOUT_VALUE = "15m";
    private static final String PREDEFINED_USER_PASSWORD = "spring.security.user.password";
    private static final List<String> REQUIRED_SECRETS = List.of(
            PGP_SIGNING_KEY_PASSPHRASE,
            FAKE_SALT_SECRET_KEY,
            SECRET_HASH_KEY,
            SECRET_ENCRYPTION_KEY,
            PREDEFINED_USER_PASSWORD);
    private static final String SECRET = "a-very-very-long-random-secret-of-the-prod-profile";
    private static final String SHORT_SECRET = "a-short-secret";

    @Test
    public void acceptsConfiguredSecretsInTheProdProfile() {
        MockEnvironment environment = prodEnvironment();

        assertDoesNotThrow(() -> prodSecretsConfig(environment),
                "Every required secret is set, so the prod profile must accept the configuration.");
    }

    @Test
    public void rejectsASecretShorterThan32CharactersInTheProdProfile() {
        for (String shortSecret : REQUIRED_SECRETS) {
            MockEnvironment environment = prodEnvironment();
            environment.setProperty(shortSecret, SHORT_SECRET);

            SecurityException e = assertThrows(SecurityException.class,
                    () -> prodSecretsConfig(environment),
                    "A short " + shortSecret + " must be rejected.");
            assertTrue(e.getMessage().contains(shortSecret),
                    "The error must name the short property " + shortSecret + " but was: " + e.getMessage());
            assertTrue(e.getMessage().contains("at least 32 characters"),
                    "The error must state the minimum length but was: " + e.getMessage());
            assertFalse(e.getMessage().contains(SHORT_SECRET),
                    "The error must name the property instead of leaking the secret but was: " + e.getMessage());
        }
    }

    @Test
    public void reportsEveryTooShortSecretInTheProdProfile() {
        MockEnvironment environment = prodEnvironment();
        REQUIRED_SECRETS.forEach(secret -> environment.setProperty(secret, SHORT_SECRET));

        SecurityException e = assertThrows(SecurityException.class,
                () -> prodSecretsConfig(environment));

        REQUIRED_SECRETS.forEach(secret -> assertTrue(e.getMessage().contains(secret),
                "The error must name every short property, including " + secret + ", but was: " + e.getMessage()));
    }

    @Test
    public void rejectsAnEmptyPredefinedSecretInTheProdProfile() {
        MockEnvironment environment = prodEnvironment();
        environment.setProperty(PREDEFINED_USER_PASSWORD, "");

        SecurityException e = assertThrows(SecurityException.class,
                () -> prodSecretsConfig(environment),
                "An empty " + PREDEFINED_USER_PASSWORD + " must be rejected.");

        assertTrue(e.getMessage().contains(PREDEFINED_USER_PASSWORD),
                "The error must name the empty property " + PREDEFINED_USER_PASSWORD + " but was: " + e.getMessage());
    }

    @Test
    public void rejectsABlankPredefinedSecretInTheProdProfile() {
        MockEnvironment environment = prodEnvironment();
        environment.setProperty(PREDEFINED_USER_PASSWORD, "   ");

        SecurityException e = assertThrows(SecurityException.class,
                () -> prodSecretsConfig(environment),
                "A whitespace-only " + PREDEFINED_USER_PASSWORD + " must be rejected.");

        assertTrue(e.getMessage().contains(PREDEFINED_USER_PASSWORD),
                "A whitespace-only secret must be treated as empty but was: " + e.getMessage());
    }

    @Test
    public void rejectsAMissingPredefinedSecretInTheProdProfile() {
        MockEnvironment withoutTheUserPassword = new MockEnvironment();
        withoutTheUserPassword.setActiveProfiles("prod");
        withoutTheUserPassword.setProperty(PGP_SIGNING_KEY_PASSPHRASE, SECRET);
        withoutTheUserPassword.setProperty(FAKE_SALT_SECRET_KEY, SECRET);
        withoutTheUserPassword.setProperty(SECRET_HASH_KEY, SECRET);
        withoutTheUserPassword.setProperty(SECRET_ENCRYPTION_KEY, SECRET);

        SecurityException e = assertThrows(SecurityException.class,
                () -> prodSecretsConfig(withoutTheUserPassword),
                "A missing " + PREDEFINED_USER_PASSWORD + " must be rejected.");

        assertTrue(e.getMessage().contains(PREDEFINED_USER_PASSWORD),
                "The error must name the missing property " + PREDEFINED_USER_PASSWORD + " but was: " + e.getMessage());
    }

    @Test
    public void doesNotRejectEmptySecretsOutsideOfTheProdProfile() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().setActiveProfiles("dev");
            context.register(ProdSecretsConfig.class);

            assertDoesNotThrow(context::refresh,
                    "The prod secrets must not be required outside of the prod profile.");
        }
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void failsTheContextWhenASecretIsBlankInTheProdProfile() {
        try (AnnotationConfigApplicationContext context = prodContext(Map.of(
                PGP_SIGNING_KEY_PASSPHRASE, SECRET,
                FAKE_SALT_SECRET_KEY, "   ",
                SECRET_HASH_KEY, SECRET,
                SECRET_ENCRYPTION_KEY, SECRET,
                PREDEFINED_USER_PASSWORD, SECRET))) {

            Throwable failure = assertThrows(Exception.class, context::refresh);

            assertInstanceOf(IllegalArgumentException.class, NestedExceptionUtils.getMostSpecificCause(failure),
                    "A blank bound secret must be rejected while the properties are bound.");
        }
    }

    @Test
    public void failsTheContextWhenASecretIsShorterThan32CharactersInTheProdProfile() {
        try (AnnotationConfigApplicationContext context = prodContext(Map.of(
                PGP_SIGNING_KEY_PASSPHRASE, SHORT_SECRET,
                FAKE_SALT_SECRET_KEY, SECRET,
                SECRET_HASH_KEY, SECRET,
                SECRET_ENCRYPTION_KEY, SECRET,
                PREDEFINED_USER_PASSWORD, SECRET))) {

            Throwable failure = assertThrows(Exception.class, context::refresh);

            String causeMessage = NestedExceptionUtils.getMostSpecificCause(failure).getMessage();
            assertTrue(causeMessage.contains(PGP_SIGNING_KEY_PASSPHRASE),
                    "The failure must name the short property " + PGP_SIGNING_KEY_PASSPHRASE
                            + " but was: " + causeMessage);
            assertTrue(causeMessage.contains("at least 32 characters"),
                    "The failure must state the minimum length but was: " + causeMessage);
        }
    }

    @Test
    public void startsTheContextWhenEverySecretIsConfiguredInTheProdProfile() {
        try (AnnotationConfigApplicationContext context = prodContext(Map.of(
                PGP_SIGNING_KEY_PASSPHRASE, SECRET,
                FAKE_SALT_SECRET_KEY, SECRET,
                SECRET_HASH_KEY, SECRET,
                SECRET_ENCRYPTION_KEY, SECRET,
                PREDEFINED_USER_PASSWORD, SECRET))) {

            assertDoesNotThrow(context::refresh,
                    "Every required secret is set, so the prod profile must start.");
        }
    }

    private MockEnvironment prodEnvironment() {
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("prod");
        REQUIRED_SECRETS.forEach(secret -> environment.setProperty(secret, SECRET));
        return environment;
    }

    private ProdSecretsConfig prodSecretsConfig(MockEnvironment environment) {
        return new ProdSecretsConfig(
                environment,
                new PgpProperties(PGP_SIGNING_KEY_FILE_VALUE, environment.getProperty(PGP_SIGNING_KEY_PASSPHRASE)),
                new SecurityProperties(
                        environment.getProperty(FAKE_SALT_SECRET_KEY),
                        environment.getProperty(SECRET_HASH_KEY),
                        environment.getProperty(SECRET_ENCRYPTION_KEY)));
    }

    private AnnotationConfigApplicationContext prodContext(Map<String, Object> secrets) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().setActiveProfiles("prod");

        Map<String, Object> properties = new HashMap<>(secrets);
        properties.put(LOGIN_TIMEOUT, LOGIN_TIMEOUT_VALUE);
        properties.put(PGP_SIGNING_KEY_FILE, PGP_SIGNING_KEY_FILE_VALUE);

        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test-secrets", properties));
        context.register(ProdSecretsPropertiesConfig.class, ProdSecretsConfig.class);
        return context;
    }

    @Configuration
    @EnableConfigurationProperties({ PgpProperties.class, SecurityProperties.class })
    static class ProdSecretsPropertiesConfig {
    }
}
