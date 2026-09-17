package hu.urvdvy.secure_password_manager.services.secret;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;

public class SecretCipherServiceImplTest {

    private static final Duration LOGIN_TIMEOUT = Duration.ofMinutes(15);
    private static final String FAKE_SALT_SECRET_KEY = "a-very-strong-FAKE-SALT-SECRET-KEY-for-testing";
    private static final String SECRET_HASH_KEY = "a-very-strong-SECRET-HASH-KEY-for-testing";
    private static final String ENCRYPTION_KEY = "a-very-strong-SECRET-ENCRYPTION-KEY-for-testing";
    private static final String OTHER_ENCRYPTION_KEY = "another-very-strong-SECRET-ENCRYPTION-KEY-for-testing";
    private static final String ACCOUNT_CONTEXT = "2f2a1a2e-8a3e-4c1c-9f1d-4d1f0c2b7a11";
    private static final String OTHER_ACCOUNT_CONTEXT = "b0d4a5f7-0cc9-4e2f-8bb0-1a2b3c4d5e6f";
    private static final String SHARED_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    private static final String CIPHERTEXT_PREFIX = "v1:";
    private static final int TOTP_SECRET_COLUMN_LENGTH = 128;

    private static SecretCipherService cipherUnder(String encryptionKey) {
        SecurityProperties securityProperties = new SecurityProperties(
                LOGIN_TIMEOUT, FAKE_SALT_SECRET_KEY, SECRET_HASH_KEY, encryptionKey);

        return new SecretCipherServiceImpl(securityProperties, new SecretGeneratorService(securityProperties));
    }

    @Test
    public void roundTripsASecretProtectedForTheSameContext() {
        SecretCipherService cipher = cipherUnder(ENCRYPTION_KEY);
        String ciphertext = cipher.encrypt(SHARED_SECRET, ACCOUNT_CONTEXT);

        assertEquals(SHARED_SECRET, cipher.decrypt(ciphertext, ACCOUNT_CONTEXT),
                "A secret protected for an account must be readable for that same account.");
    }

    @Test
    public void neverCarriesTheSecretItWasGivenIntoTheStoredValue() {
        SecretCipherService cipher = cipherUnder(ENCRYPTION_KEY);
        String ciphertext = cipher.encrypt(SHARED_SECRET, ACCOUNT_CONTEXT);

        assertTrue(ciphertext.startsWith(CIPHERTEXT_PREFIX),
                "The stored value must announce the version of the format it was written in, but was: " + ciphertext);
        assertFalse(ciphertext.contains(SHARED_SECRET),
                "The shared secret must not appear in the stored value, but was: " + ciphertext);
        assertNotEquals(SHARED_SECRET, ciphertext,
                "The stored value must not be the shared secret itself.");
    }

    @Test
    public void protectsTheSameSecretDifferentlyEveryTime() {
        SecretCipherService cipher = cipherUnder(ENCRYPTION_KEY);

        String first = cipher.encrypt(SHARED_SECRET, ACCOUNT_CONTEXT);
        String second = cipher.encrypt(SHARED_SECRET, ACCOUNT_CONTEXT);

        assertNotEquals(first, second,
                "Two writes of the same secret must not produce the same stored value, or equal secrets "
                        + "would be visible as such in the database.");
        assertEquals(SHARED_SECRET, cipher.decrypt(second, ACCOUNT_CONTEXT),
                "A fresh nonce must not stop the secret from being read back.");
    }

    @Test
    public void keepsAProtectedTotpSecretInsideTheColumnItIsStoredIn() {
        SecretCipherService cipher = cipherUnder(ENCRYPTION_KEY);
        String ciphertext = cipher.encrypt(SHARED_SECRET, ACCOUNT_CONTEXT);

        assertTrue(ciphertext.length() <= TOTP_SECRET_COLUMN_LENGTH,
                "The protected form of a 160 bit shared secret has to fit into the "
                        + TOTP_SECRET_COLUMN_LENGTH + " character totp_secret column, but was "
                        + ciphertext.length() + " characters long.");
    }

    @Test
    public void refusesASecretWrittenUnderAnotherKey() {
        String ciphertext = cipherUnder(OTHER_ENCRYPTION_KEY).encrypt(SHARED_SECRET, ACCOUNT_CONTEXT);

        assertNull(cipherUnder(ENCRYPTION_KEY).decrypt(ciphertext, ACCOUNT_CONTEXT),
                "A secret written under another key must be unreadable instead of being read as something else.");
    }

    @Test
    public void refusesASecretProtectedForAnotherContext() {
        SecretCipherService cipher = cipherUnder(ENCRYPTION_KEY);
        String ciphertext = cipher.encrypt(SHARED_SECRET, OTHER_ACCOUNT_CONTEXT);

        assertNull(cipher.decrypt(ciphertext, ACCOUNT_CONTEXT),
                "A value protected for another account must not be readable, so a secret cannot be moved "
                        + "between the rows of two accounts.");
    }

    @Test
    public void refusesAStoredValueThatWasTamperedWith() {
        SecretCipherService cipher = cipherUnder(ENCRYPTION_KEY);
        String ciphertext = cipher.encrypt(SHARED_SECRET, ACCOUNT_CONTEXT);

        String payload = ciphertext.substring(CIPHERTEXT_PREFIX.length());
        char lastCharacter = payload.charAt(payload.length() - 1);
        String tampered = CIPHERTEXT_PREFIX
                + payload.substring(0, payload.length() - 1)
                + (lastCharacter == 'A' ? 'B' : 'A');

        assertNull(cipher.decrypt(tampered, ACCOUNT_CONTEXT),
                "A stored value that was changed must fail its integrity check instead of decrypting.");
    }

    @Test
    public void refusesAStoredValueThatIsNotACiphertext() {
        SecretCipherService cipher = cipherUnder(ENCRYPTION_KEY);

        assertNull(cipher.decrypt(SHARED_SECRET, ACCOUNT_CONTEXT),
                "A plain text secret stored before encryption was introduced must not be accepted as a ciphertext.");
        assertNull(cipher.decrypt("v1:not-base64!!", ACCOUNT_CONTEXT),
                "A value that only claims the format must be unreadable rather than an error.");
        assertNull(cipher.decrypt("v1:", ACCOUNT_CONTEXT),
                "An empty payload must be unreadable rather than an error.");
        assertNull(cipher.decrypt("v1:c2hvcnQ", ACCOUNT_CONTEXT),
                "A payload too short to carry a nonce and a tag must be unreadable.");
    }
}
