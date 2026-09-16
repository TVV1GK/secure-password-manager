package hu.urvdvy.secure_password_manager.configurations.security;

import java.nio.file.Files;
import java.nio.file.Path;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPSecretKey;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.mock.env.MockEnvironment;

import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;

public class PgpSigningKeyConfigTest {

    private static final String DEFAULT_FILE_PATH = "test-pgp-signing-key.asc";
    private static final String PASSPHRASE = "test-passphrase";

    private final PgpSigningKeyConfig config = new PgpSigningKeyConfig();

    @BeforeAll
    public static void registerBouncyCastle() {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }
    }

    @AfterEach
    public void deleteTheDefaultSigningKeyFileIfItExists() {
        uncheckedDelete(Path.of(DEFAULT_FILE_PATH));
    }

    @Test
    public void generatesAndPersistsANewKeyWhenNoFileExistsInADevProfile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.asc");
        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("dev");

        PGPSecretKey generatedKey = config.pgpSigningKey(
                environment, new PgpProperties(keyPath.toString(), PASSPHRASE));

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
                environment, new PgpProperties(keyPath.toString(), PASSPHRASE));

        PGPSecretKey reloadedKey = config.pgpSigningKey(
                environment, new PgpProperties(keyPath.toString(), PASSPHRASE));

        assertArrayEquals(
                firstKey.getPublicKey().getFingerprint(),
                reloadedKey.getPublicKey().getFingerprint(),
                "Reloading an existing key file should return the same key, not a freshly generated one.");
    }

    @Test
    public void loadsAnExistingKeyEvenInTheProdProfile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.asc");
        MockEnvironment devEnvironment = new MockEnvironment();
        devEnvironment.setActiveProfiles("dev");
        PGPSecretKey generatedKey = config.pgpSigningKey(
                devEnvironment, new PgpProperties(keyPath.toString(), PASSPHRASE));

        MockEnvironment prodEnvironment = new MockEnvironment();
        prodEnvironment.setActiveProfiles("prod");

        PGPSecretKey loadedKey = config.pgpSigningKey(
                prodEnvironment, new PgpProperties(keyPath.toString(), PASSPHRASE));

        assertArrayEquals(
                generatedKey.getPublicKey().getFingerprint(),
                loadedKey.getPublicKey().getFingerprint());
    }

    @Test
    public void fallsBackToTheDefaultFilePathWhenNoneIsConfigured() throws Exception {
        Path defaultKeyPath = Path.of(DEFAULT_FILE_PATH);
        uncheckedDelete(defaultKeyPath);

        MockEnvironment environment = new MockEnvironment();
        environment.setActiveProfiles("dev");

        PGPSecretKey generatedKey = config.pgpSigningKey(environment, "", DEFAULT_FILE_PATH, PASSPHRASE);

        assertNotNull(generatedKey);
        assertTrue(Files.exists(defaultKeyPath),
                "A key generated without an explicit path must be written to the default location.");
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
