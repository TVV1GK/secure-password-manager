package hu.urvdvy.secure_password_manager.configurations.security;

import java.nio.file.Files;
import java.nio.file.Path;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPSecretKey;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;

public class PgpSigningKeyConfigTest {

    private static final String DEFAULT_FILE_PATH = "pgp-signing-key.asc";
    private static final String PASSPHRASE = "test-passphrase";

    private final PgpSigningKeyConfig config = new PgpSigningKeyConfig();

    @BeforeAll
    public static void registerBouncyCastle() {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }
    }

    @Test
    public void generatesAndPersistsANewKeyWhenNoFileExistsInADevProfile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.asc");
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("dev");

        PGPSecretKey generatedKey = config.pgpSigningKey(
                environment, keyPath.toString(), PASSPHRASE);

        assertNotNull(generatedKey);
        assertTrue(Files.exists(keyPath), "The generated key must be persisted to disk.");
        assertTrue(uncheckedSize(keyPath) > 0, "The persisted key file must not be empty.");
    }

    @Test
    public void loadsAnExistingKeyFileInsteadOfGeneratingANewOne(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.asc");
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("dev");

        PGPSecretKey firstKey = config.pgpSigningKey(
                environment, keyPath.toString(), PASSPHRASE);

        PGPSecretKey reloadedKey = config.pgpSigningKey(
                environment, keyPath.toString(), PASSPHRASE);

        assertArrayEquals(
                firstKey.getPublicKey().getFingerprint(),
                reloadedKey.getPublicKey().getFingerprint(),
                "Reloading an existing key file should return the same key, not a freshly generated one.");
    }

    @Test
    public void throwsWhenNoKeyIsAvailableInTheProdProfile(@TempDir Path tempDir) {
        Path keyPath = tempDir.resolve("does-not-exist.asc");
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("prod");

        IllegalStateException e = assertThrows(IllegalStateException.class, () -> config.pgpSigningKey(
                environment, keyPath.toString(), PASSPHRASE));
        assertTrue(e.getMessage().contains("No PGP signing key is available"),
                "Expected error message not found.");
    }

    @Test
    public void loadsAnExistingKeyEvenInTheProdProfile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.asc");
        MockEnvironment devEnvironment = new MockEnvironment();
        devEnvironment.setActiveProfiles("dev");
        PGPSecretKey generatedKey = config.pgpSigningKey(
                devEnvironment, keyPath.toString(), PASSPHRASE);

        MockEnvironment prodEnvironment = new MockEnvironment();
        prodEnvironment.setActiveProfiles("prod");

        PGPSecretKey loadedKey = config.pgpSigningKey(
                prodEnvironment, keyPath.toString(), PASSPHRASE);

        assertArrayEquals(
                generatedKey.getPublicKey().getFingerprint(),
                loadedKey.getPublicKey().getFingerprint());
    }

    @Test
    public void fallsBackToTheDefaultFilePathWhenNoneIsConfigured() throws Exception {
        Path defaultKeyPath = Path.of(DEFAULT_FILE_PATH);
        Assumptions.assumeFalse(Files.exists(defaultKeyPath),
                "Skipping: a signing key already exists at the default location.");

        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("dev");

        try {
            PGPSecretKey generatedKey = config.pgpSigningKey(environment, "", PASSPHRASE);

            assertNotNull(generatedKey);
            assertTrue(Files.exists(defaultKeyPath),
                    "A key generated without an explicit path must be written to the default location.");
        } finally {
            uncheckedDelete(defaultKeyPath);
        }
    }

    private long uncheckedSize(Path path) {
        try {
            return Files.size(path);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private void uncheckedDelete(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}
