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

public class PgpSecretKeyConfigTest {

    private static final String PASSPHRASE = "test-passphrase";

    private static PGPSecretKey secretKey;

    private final PgpSecretKeyConfig config = new PgpSecretKeyConfig();

    @BeforeAll
    public static void generateTheSecretKey() throws Exception {
        secretKey = PgpTestKeys.generateSecretKey(PASSPHRASE, "secure-password-manager-test");
    }

    @Test
    public void loadsAnArmoredKeyFile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("secret-key.asc");
        PgpTestKeys.writeSecretKey(keyPath, secretKey, true);

        PGPSecretKey loadedKey = config.pgpSecretKey(new PgpProperties(keyPath.toString(), PASSPHRASE));

        assertArrayEquals(secretKey.getPublicKey().getFingerprint(), loadedKey.getPublicKey().getFingerprint());
    }

    @Test
    public void loadsABinaryKeyFile(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("secret-key.gpg");
        PgpTestKeys.writeSecretKey(keyPath, secretKey, false);

        PGPSecretKey loadedKey = config.pgpSecretKey(new PgpProperties(keyPath.toString(), PASSPHRASE));

        assertArrayEquals(secretKey.getPublicKey().getFingerprint(), loadedKey.getPublicKey().getFingerprint());
    }

    @SuppressWarnings("ThrowableResultIgnored")
    @Test
    public void failsWhenTheKeyFileDoesNotExist(@TempDir Path tempDir) {
        Path keyPath = tempDir.resolve("missing.asc");

        assertThrows(NoSuchFileException.class,
                () -> config.pgpSecretKey(new PgpProperties(keyPath.toString(), PASSPHRASE)),
                "A missing key file must fail startup instead of generating a new key.");
    }

    @SuppressWarnings("ThrowableResultIgnored")
    @Test
    public void failsWhenThePassphraseDoesNotUnlockTheKey(@TempDir Path tempDir) throws Exception {
        Path keyPath = tempDir.resolve("secret-key.asc");
        PgpTestKeys.writeSecretKey(keyPath, secretKey, true);

        assertThrows(PGPException.class,
                () -> config.pgpSecretKey(new PgpProperties(keyPath.toString(), "the-wrong-passphrase")),
                "A wrong passphrase must fail startup rather than the first signing request.");
    }

    @SuppressWarnings("ThrowableResultIgnored")
    @Test
    public void rejectsABlankKeyFilePath() {
        assertThrows(IllegalArgumentException.class, () -> new PgpProperties("  ", PASSPHRASE));
        assertThrows(IllegalArgumentException.class, () -> new PgpProperties(null, PASSPHRASE));
    }
}
