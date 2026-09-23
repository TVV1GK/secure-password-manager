package hu.urvdvy.secure_password_manager.services.secret;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Objects;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;

@Service
public class SecretGeneratorServiceImpl implements SecretGeneratorService {

    private static final String DEFAULT_HASH_ALGORITHM = "SHA-256";
    private static final String KEYED_HASH_ALGORITHM = "HmacSHA256";
    private static final Base64.Encoder BASE64_URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final SecureRandom secureRandom = new SecureRandom();
    private final byte[] secretHashKey;

    public SecretGeneratorServiceImpl(SecurityProperties securityProperties) {
        this.secretHashKey = securityProperties.secretHashKey().getBytes(StandardCharsets.UTF_8);
    }

    @Override
    public String generateEncodedSecret(int byteCount) {
        return BASE64_URL_ENCODER.encodeToString(generateRandomBytes(byteCount));
    }

    @Override
    public byte[] generateRandomBytes(int byteCount) {
        if (byteCount <= 0) {
            throw new IllegalArgumentException("Byte count must be positive but was " + byteCount + ".");
        }

        byte[] bytes = new byte[byteCount];
        secureRandom.nextBytes(bytes);
        return bytes;
    }

    @Override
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

    @Override
    public String hash(String value) {
        Objects.requireNonNull(value, "Value to hash must not be null.");

        try {
            byte[] digest = MessageDigest.getInstance(DEFAULT_HASH_ALGORITHM)
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(DEFAULT_HASH_ALGORITHM + " algorithm is not available.", e);
        }
    }

    @Override
    public String hashKeyed(String value) {
        Objects.requireNonNull(value, "Value to hash must not be null.");

        try {
            Mac mac = Mac.getInstance(KEYED_HASH_ALGORITHM);
            mac.init(new SecretKeySpec(secretHashKey, KEYED_HASH_ALGORITHM));
            byte[] digest = mac.doFinal(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException(KEYED_HASH_ALGORITHM + " algorithm is not available.", e);
        }
    }

    @Override
    public boolean hashMatches(String value, String expectedHash) {
        if (value == null || expectedHash == null) {
            return false;
        }

        return MessageDigest.isEqual(
                hash(value).getBytes(StandardCharsets.UTF_8),
                expectedHash.getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public boolean hashKeyedMatches(String value, String expectedHash) {
        if (value == null || expectedHash == null) {
            return false;
        }

        return MessageDigest.isEqual(
                hashKeyed(value).getBytes(StandardCharsets.UTF_8),
                expectedHash.getBytes(StandardCharsets.UTF_8));
    }
}
