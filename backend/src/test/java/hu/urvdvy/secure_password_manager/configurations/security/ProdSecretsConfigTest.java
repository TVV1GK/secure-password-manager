package hu.urvdvy.secure_password_manager.configurations.security;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.env.MockEnvironment;

public class ProdSecretsConfigTest {

    private static final List<String> REQUIRED_SECRETS = List.of(
            "spm.pgp.signing-key-passphrase",
            "spm.security.fake-salt-secret-key",
            "spm.security.secret-hash-key",
            "spring.security.user.password");
    private static final String SECRET = "a-very-very-long-random-secret-of-the-prod-profile";

    @Test
    public void acceptsConfiguredSecretsInTheProdProfile() {
        MockEnvironment environment = prodEnvironment();

        assertDoesNotThrow(() -> new ProdSecretsConfig(environment));
    }

    @Test
    public void rejectsAnEmptySecretInTheProdProfile() {
        for (String emptySecret : REQUIRED_SECRETS) {
            MockEnvironment environment = prodEnvironment();
            environment.setProperty(emptySecret, "");

            SecurityException e = assertThrows(SecurityException.class,
                    () -> new ProdSecretsConfig(environment));
            assertTrue(e.getMessage().contains(emptySecret),
                    "The error must name the empty property " + emptySecret + ".");
        }
    }

    @Test
    public void rejectsASecretShorterThan32CharactersInTheProdProfile() {
        for (String shortSecret : REQUIRED_SECRETS) {
            MockEnvironment environment = prodEnvironment();
            environment.setProperty(shortSecret, "a-short-secret");

            SecurityException e = assertThrows(SecurityException.class,
                    () -> new ProdSecretsConfig(environment));
            assertTrue(e.getMessage().contains(shortSecret),
                    "The error must name the short property " + shortSecret + ".");
            assertTrue(e.getMessage().contains("at least 32 characters"),
                    "The error must state the minimum length but was: " + e.getMessage());
        }
    }

    @Test
    public void rejectsABlankSecretInTheProdProfile() {
        MockEnvironment environment = prodEnvironment();
        environment.setProperty("spm.security.fake-salt-secret-key", "   ");

        SecurityException e = assertThrows(SecurityException.class,
                () -> new ProdSecretsConfig(environment));
        assertTrue(e.getMessage().contains("spm.security.fake-salt-secret-key"),
                "A whitespace-only secret must be treated as empty.");
    }

    @Test
    public void rejectsEveryMissingSecretInTheProdProfile() {
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("prod");

        SecurityException e = assertThrows(SecurityException.class,
                () -> new ProdSecretsConfig(environment));
        REQUIRED_SECRETS.forEach(secret -> assertTrue(e.getMessage().contains(secret),
                "The error must name the missing property " + secret + "."));
    }

    @Test
    public void doesNotRejectEmptySecretsOutsideOfTheProdProfile() {
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.getEnvironment().setActiveProfiles("dev");
            context.register(ProdSecretsConfig.class);

            assertDoesNotThrow(context::refresh);
        }
    }

    @Test
    public void failsTheContextWhenASecretIsMissingInTheProdProfile() {
        try (AnnotationConfigApplicationContext context = prodContext(Map.of(
                "spm.pgp.signing-key-passphrase", "",
                "spm.security.fake-salt-secret-key", SECRET,
                "spm.security.secret-hash-key", SECRET,
                "spring.security.user.password", SECRET))) {

            Throwable failure = assertThrows(Exception.class, context::refresh);

            assertTrue(NestedExceptionUtils.getMostSpecificCause(failure).getMessage()
                    .contains("spm.pgp.signing-key-passphrase"));
        }
    }

    @Test
    public void startsTheContextWhenEverySecretIsConfiguredInTheProdProfile() {
        try (AnnotationConfigApplicationContext context = prodContext(Map.of(
                "spm.pgp.signing-key-passphrase", SECRET,
                "spm.security.fake-salt-secret-key", SECRET,
                "spm.security.secret-hash-key", SECRET,
                "spring.security.user.password", SECRET))) {

            assertDoesNotThrow(context::refresh);
        }
    }

    private MockEnvironment prodEnvironment() {
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("prod");
        REQUIRED_SECRETS.forEach(secret -> environment.setProperty(secret, SECRET));
        return environment;
    }

    private AnnotationConfigApplicationContext prodContext(Map<String, Object> secrets) {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.getEnvironment().setActiveProfiles("prod");
        context.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("test-secrets", secrets));
        context.register(ProdSecretsConfig.class);
        return context;
    }
}
