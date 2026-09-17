package hu.urvdvy.secure_password_manager.services.secret;

import java.time.Duration;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;

public class SecretGeneratorServiceTest {

    private static final Duration LOGIN_TIMEOUT = Duration.ofMinutes(15);
    private static final String FAKE_SALT_SECRET_KEY = "a-very-strong-FAKE-SALT-SECRET-KEY-for-testing";
    private static final String SECRET_HASH_KEY = "a-very-strong-SECRET-HASH-KEY-for-testing";
    private static final String SECRET_ENCRYPTION_KEY = "a-very-strong-SECRET-ENCRYPTION-KEY-for-testing";
    private static final String OTHER_SECRET_HASH_KEY = "another-test-secret-hash-key-long-enough";
    private static final String SHA256_OF_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    private static final String SHA256_OF_123456 = "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92";
    private static final String KEYED_HASH_OF_123456 = "cbdb691d13f8e689313d32ae894c1d1ebffbe1aa27c9bbf17a2b3b5ce9fcca62";

    private SecretGeneratorService secretGeneratorService;

    private static SecretGeneratorService serviceHashingUnder(String secretHashKey) {
        return new SecretGeneratorService(
                new SecurityProperties(LOGIN_TIMEOUT, FAKE_SALT_SECRET_KEY, secretHashKey, SECRET_ENCRYPTION_KEY));
    }

    @BeforeEach
    public void setUp() {
        secretGeneratorService = serviceHashingUnder(SECRET_HASH_KEY);
    }

    @Test
    public void generateEncodedSecretReturnsUnpaddedBase64UrlOfTheRequestedSize() {
        String secret = secretGeneratorService.generateEncodedSecret(32);

        assertEquals(32, Base64.getUrlDecoder().decode(secret).length,
                "The secret must encode the requested number of random bytes.");
        assertFalse(secret.contains("="), "The encoded secret must not be padded.");
        assertTrue(secret.matches("[A-Za-z0-9_-]+"),
                "Expected an URL safe Base64 secret but was: " + secret);
    }

    @Test
    public void generateEncodedSecretDoesNotRepeat() {
        Set<String> secrets = new HashSet<>();
        for (int i = 0; i < 100; i++) {
            secrets.add(secretGeneratorService.generateEncodedSecret(32));
        }

        assertEquals(100, secrets.size(), "Every generated secret must be unique.");
    }

    @Test
    public void generateEncodedSecretRejectsNonPositiveByteCounts() {
        IllegalArgumentException zeroException = assertThrows(IllegalArgumentException.class,
                () -> secretGeneratorService.generateEncodedSecret(0));
        assertMessageContains(zeroException, "Byte count must be positive");
        assertMessageContains(zeroException, "was 0");

        IllegalArgumentException negativeException = assertThrows(IllegalArgumentException.class,
                () -> secretGeneratorService.generateEncodedSecret(-1));
        assertMessageContains(negativeException, "Byte count must be positive");
        assertMessageContains(negativeException, "was -1");
    }

    @Test
    public void generateRandomStringHonoursTheLengthAndTheCharset() {
        String code = secretGeneratorService.generateRandomString(6, "0123456789");

        assertEquals(6, code.length(), "The generated string must have the requested length.");
        assertTrue(code.matches("[0-9]{6}"),
                "Expected a six digit code but was: " + code);
    }

    @Test
    public void generateRandomStringCanUseEveryCharacterOfTheCharset() {
        String charset = "ABCD";
        Set<Character> seen = new HashSet<>();
        for (int i = 0; i < 500; i++) {
            for (char character : secretGeneratorService.generateRandomString(8, charset).toCharArray()) {
                seen.add(character);
            }
        }

        assertEquals(Set.of('A', 'B', 'C', 'D'), seen,
                "Every character of the charset must be reachable.");
    }

    @Test
    public void generateRandomStringRejectsInvalidArguments() {
        IllegalArgumentException zeroLengthException = assertThrows(IllegalArgumentException.class,
                () -> secretGeneratorService.generateRandomString(0, "0123456789"));
        assertMessageContains(zeroLengthException, "Length must be positive");
        assertMessageContains(zeroLengthException, "was 0");

        IllegalArgumentException negativeLengthException = assertThrows(IllegalArgumentException.class,
                () -> secretGeneratorService.generateRandomString(-1, "0123456789"));
        assertMessageContains(negativeLengthException, "Length must be positive");
        assertMessageContains(negativeLengthException, "was -1");

        IllegalArgumentException emptyCharsetException = assertThrows(IllegalArgumentException.class,
                () -> secretGeneratorService.generateRandomString(6, ""));
        assertMessageContains(emptyCharsetException, "Character set must not be empty");

        IllegalArgumentException nullCharsetException = assertThrows(IllegalArgumentException.class,
                () -> secretGeneratorService.generateRandomString(6, null));
        assertMessageContains(nullCharsetException, "Character set must not be empty");
    }

    @Test
    public void hashReturnsTheLowercaseSha256HexDigest() {
        assertEquals(SHA256_OF_ABC, secretGeneratorService.hash("abc"),
                "Hashing must return the lowercase hex encoded SHA-256 digest.");
    }

    @Test
    public void hashIsDeterministicAndValueDependent() {
        assertEquals(secretGeneratorService.hash("value"), secretGeneratorService.hash("value"));
        assertNotEquals(secretGeneratorService.hash("value"), secretGeneratorService.hash("other"));
    }

    @Test
    public void hashRejectsNullValues() {
        NullPointerException nullValueException = assertThrows(NullPointerException.class,
                () -> secretGeneratorService.hash(null));
        assertMessageContains(nullValueException, "Value to hash must not be null");
    }

    @Test
    public void hashMatchesOnlyAcceptsTheValueBehindTheDigest() {
        String expectedHash = secretGeneratorService.hash("123456");

        assertTrue(secretGeneratorService.hashMatches("123456", expectedHash));
        assertFalse(secretGeneratorService.hashMatches("123457", expectedHash));
        assertFalse(secretGeneratorService.hashMatches("123456", "not-a-digest"));
        assertTrue(secretGeneratorService.hashMatches("abc", SHA256_OF_ABC));
    }

    @Test
    public void hashMatchesIsFalseWhenThereIsNothingToCompareAgainst() {
        assertFalse(secretGeneratorService.hashMatches("123456", null),
                "A missing digest must never match.");
        assertFalse(secretGeneratorService.hashMatches(null, SHA256_OF_ABC),
                "A missing value must never match a digest.");
        assertFalse(secretGeneratorService.hashMatches(null, null),
                "An incomplete comparison must not be mistaken for a successful one.");
    }

    @Test
    public void hashKeyedIsTheExpectedHmacSha256Digest() {
        assertEquals(KEYED_HASH_OF_123456, secretGeneratorService.hashKeyed("123456"),
                "Stored secrets must be hashed with HMAC-SHA-256 under the configured secret key.");
    }

    @Test
    public void hashKeyedIsDeterministicSoStoredDigestsStayLookupable() {
        assertEquals(secretGeneratorService.hashKeyed("123456"), secretGeneratorService.hashKeyed("123456"),
                "A deterministic digest is required to look a stored secret up by its digest.");
        assertNotEquals(secretGeneratorService.hashKeyed("123456"), secretGeneratorService.hashKeyed("123457"),
                "Different values must not share a keyed digest.");
    }

    @Test
    public void hashKeyedDependsOnTheSecretKey() {
        SecretGeneratorService otherKeyService = serviceHashingUnder(OTHER_SECRET_HASH_KEY);

        assertNotEquals(secretGeneratorService.hashKeyed("123456"), otherKeyService.hashKeyed("123456"),
                "The same value must not hash to the same digest under another key, otherwise the digest "
                        + "could be resolved without the key.");
    }

    @Test
    public void hashKeyedIsNotTheUnkeyedDigestOfTheSameValue() {
        assertNotEquals(SHA256_OF_123456, secretGeneratorService.hashKeyed("123456"),
                "A short stored secret must not be recoverable from a table of unkeyed digests.");
        assertTrue(secretGeneratorService.hashKeyed("123456").matches("[0-9a-f]{64}"),
                "Expected a 256 bit lowercase hex encoded digest but was: "
                        + secretGeneratorService.hashKeyed("123456"));
    }

    @Test
    public void hashKeyedRejectsNullValues() {
        NullPointerException exception = assertThrows(NullPointerException.class,
                () -> secretGeneratorService.hashKeyed(null));

        assertMessageContains(exception, "Value to hash must not be null");
    }

    @Test
    public void hashKeyedMatchesOnlyAcceptsTheValueBehindTheDigest() {
        String expectedHash = secretGeneratorService.hashKeyed("123456");

        assertTrue(secretGeneratorService.hashKeyedMatches("123456", expectedHash));
        assertFalse(secretGeneratorService.hashKeyedMatches("123457", expectedHash));
        assertFalse(secretGeneratorService.hashKeyedMatches("123456", "not-a-digest"));
    }

    @Test
    public void hashKeyedMatchesRejectsADigestMadeWithAnotherSecretKey() {
        String otherKeyDigest = serviceHashingUnder(OTHER_SECRET_HASH_KEY).hashKeyed("123456");

        assertFalse(secretGeneratorService.hashKeyedMatches("123456", otherKeyDigest),
                "A digest produced under another key must never be accepted.");
    }

    @Test
    public void hashKeyedMatchesIsFalseWhenThereIsNothingToCompareAgainst() {
        assertFalse(secretGeneratorService.hashKeyedMatches("123456", null),
                "A missing digest must never match.");
        assertFalse(secretGeneratorService.hashKeyedMatches(null, KEYED_HASH_OF_123456),
                "A missing code must never match.");
        assertFalse(secretGeneratorService.hashKeyedMatches(null, null),
                "An incomplete comparison must not be mistaken for a successful one.");
    }

    private static void assertMessageContains(RuntimeException exception, String expectedPart) {
        String message = exception.getMessage();
        assertTrue(message != null && message.contains(expectedPart),
                "Expected message to contain '" + expectedPart + "' but was: " + message);
    }
}
