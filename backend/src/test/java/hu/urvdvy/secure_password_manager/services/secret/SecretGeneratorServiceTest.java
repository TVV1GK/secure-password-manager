package hu.urvdvy.secure_password_manager.services.secret;

import java.util.Base64;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

public class SecretGeneratorServiceTest {

    private static final String SHA256_OF_ABC =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    private SecretGeneratorService secretGeneratorService;

    @BeforeEach
    public void setUp() {
        ResourceBundleMessageSource messageSource = new ResourceBundleMessageSource();
        messageSource.setBasename("messages/messages");
        messageSource.setDefaultEncoding("UTF-8");
        messageSource.setFallbackToSystemLocale(false);
        messageSource.setDefaultLocale(Locale.ENGLISH);

        secretGeneratorService = new SecretGeneratorService(new LocalizationService(messageSource));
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
    public void hashSupportsAnExplicitAlgorithm() {
        assertEquals("a9993e364706816aba3e25717850c26c9cd0d89d",
                secretGeneratorService.hash("abc", "SHA-1"));
        assertTrue(secretGeneratorService.hash("abc", "SHA-512").matches("[0-9a-f]{128}"));
    }

    @Test
    public void hashThrowsApiExceptionWhenTheAlgorithmIsUnavailable() {
        ApiException exception = assertThrows(ApiException.class,
                () -> secretGeneratorService.hash("abc", "not-a-digest"));

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, exception.getStatus());
        assertMessageContains(exception, "not-a-digest");
        assertMessageContains(exception, "algorithm not available");
    }

    @Test
    public void hashRejectsNullValues() {
        NullPointerException nullValueException = assertThrows(NullPointerException.class,
                () -> secretGeneratorService.hash(null));
        assertMessageContains(nullValueException, "Value to hash must not be null");

        NullPointerException nullAlgorithmException = assertThrows(NullPointerException.class,
                () -> secretGeneratorService.hash(null, "SHA-256"));
        assertMessageContains(nullAlgorithmException, "Value to hash must not be null");

        NullPointerException nullAlgorithmOnlyException = assertThrows(NullPointerException.class,
                () -> secretGeneratorService.hash("abc", null));
        assertMessageContains(nullAlgorithmOnlyException, "Hash algorithm must not be null");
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
    }

    private static void assertMessageContains(RuntimeException exception, String expectedPart) {
        String message = exception.getMessage();
        assertTrue(message != null && message.contains(expectedPart),
                "Expected message to contain '" + expectedPart + "' but was: " + message);
    }
}
