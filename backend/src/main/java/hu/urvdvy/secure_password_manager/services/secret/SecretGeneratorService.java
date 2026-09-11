package hu.urvdvy.secure_password_manager.services.secret;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class SecretGeneratorService {

    public static final String DEFAULT_HASH_ALGORITHM = "SHA-256";
    private static final Base64.Encoder BASE64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private final LocalizationService ls;
    private final SecureRandom secureRandom = new SecureRandom();

    public String generateEncodedSecret(int byteCount) {
        if (byteCount <= 0) {
            throw new IllegalArgumentException("Byte count must be positive but was " + byteCount + ".");
        }

        byte[] bytes = new byte[byteCount];
        secureRandom.nextBytes(bytes);
        return BASE64_URL_ENCODER.encodeToString(bytes);
    }

    public String generateRandomString(int length, String charset) {
        if (length <= 0) {
            throw new IllegalArgumentException("Length must be positive but was " + length + ".");
        }
        if (charset == null || charset.isEmpty()) {
            throw new IllegalArgumentException("Character set must not be empty.");
        }

        StringBuilder secret = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            secret.append(charset.charAt(secureRandom.nextInt(charset.length())));
        }
        return secret.toString();
    }

    public String hash(String value) {
        return hash(value, DEFAULT_HASH_ALGORITHM);
    }

    public String hash(String value, String algorithm) {
        Objects.requireNonNull(value, "Value to hash must not be null.");
        Objects.requireNonNull(algorithm, "Hash algorithm must not be null.");

        try {
            byte[] digest = MessageDigest.getInstance(algorithm).digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.server"), e);
        }
    }

    public boolean hashMatches(String value, String expectedHash) {
        return hashMatches(value, expectedHash, DEFAULT_HASH_ALGORITHM);
    }

    public boolean hashMatches(String value, String expectedHash, String algorithm) {
        if (expectedHash == null) {
            return false;
        }

        return MessageDigest.isEqual(
                hash(value, algorithm).getBytes(StandardCharsets.UTF_8),
                expectedHash.getBytes(StandardCharsets.UTF_8));
    }
}
