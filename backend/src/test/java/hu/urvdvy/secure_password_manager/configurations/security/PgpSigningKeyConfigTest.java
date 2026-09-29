package hu.urvdvy.secure_password_manager.configurations.security;

import java.nio.file.NoSuchFileException;
import java.nio.file.Path;

import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSecretKey;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;

public class PgpSigningKeyConfigTest {

    private static final String PASSPHRASE = "test-passphrase";

    private static PGPSecretKey signingKey;

    private final PgpSigningKeyConfig config = new PgpSigningKeyConfig();

    @BeforeAll
    public static void generateTheSigningKey() throws Exception {
        signingKey = PgpTestKeys.generateSigningKey(PASSPHRASE, "secure-password-manager-test");
    }

    @Test
    public void loadsAnArmoredKeyFile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.asc");
        PgpTestKeys.writeSigningKey(keyPath, signingKey, true);

        PGPSecretKey loadedKey = config.pgpSigningKey(new PgpProperties(keyPath.toString(), PASSPHRASE));

        assertArrayEquals(signingKey.getPublicKey().getFingerprint(), loadedKey.getPublicKey().getFingerprint());
    }

    @Test
    public void loadsABinaryKeyFile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.gpg");
        PgpTestKeys.writeSigningKey(keyPath, signingKey, false);

        PGPSecretKey loadedKey = config.pgpSigningKey(new PgpProperties(keyPath.toString(), PASSPHRASE));

        assertArrayEquals(signingKey.getPublicKey().getFingerprint(), loadedKey.getPublicKey().getFingerprint());
    }

    @SuppressWarnings("ThrowableResultIgnored")
    @Test
    public void failsWhenTheKeyFileDoesNotExist(@TempDir Path tempDir) {
        Path keyPath = tempDir.resolve("missing.asc");

        assertThrows(NoSuchFileException.class,
                () -> config.pgpSigningKey(new PgpProperties(keyPath.toString(), PASSPHRASE)),
                "A missing key file must fail startup instead of generating a new key.");
    }

    @SuppressWarnings("ThrowableResultIgnored")
    @Test
    public void failsWhenThePassphraseDoesNotUnlockTheKey(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("signing-key.asc");
        PgpTestKeys.writeSigningKey(keyPath, signingKey, true);

        assertThrows(PGPException.class,
                () -> config.pgpSigningKey(new PgpProperties(keyPath.toString(), "the-wrong-passphrase")),
                "A wrong passphrase must fail startup rather than the first signing request.");
    }

    @SuppressWarnings("ThrowableResultIgnored")
    @Test
    public void rejectsABlankKeyFilePath() {
        assertThrows(IllegalArgumentException.class, () -> new PgpProperties("  ", PASSPHRASE));
        assertThrows(IllegalArgumentException.class, () -> new PgpProperties(null, PASSPHRASE));
    }
}
