package hu.urvdvy.secure_password_manager.services.secret;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;

@Service
public class SecretCipherServiceImpl implements SecretCipherService {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String KEY_ALGORITHM = "AES";
    private static final String KEY_DERIVATION_INFO = "v1/spm/secret-encryption-key";
    private static final int KEY_LENGTH_BYTES = 32;
    private static final int NONCE_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;
    private static final Base64.Encoder CIPHERTEXT_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder CIPHERTEXT_DECODER = Base64.getUrlDecoder();

    private final SecretGeneratorService secretGeneratorService;
    private final SecretKey secretKey;

    public SecretCipherServiceImpl(
            SecurityProperties securityProperties,
            SecretGeneratorService secretGeneratorService) {
        this.secretGeneratorService = secretGeneratorService;
        this.secretKey = deriveKey(securityProperties.secretEncryptionKey());
    }

    @Override
    public String encrypt(String plaintext, String associatedData) {
        Objects.requireNonNull(plaintext, "The secret to protect must not be null.");
        Objects.requireNonNull(associatedData, "The associated data must not be null.");

        byte[] nonce = secretGeneratorService.generateRandomBytes(NONCE_LENGTH_BYTES);

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));

            byte[] encrypted = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] payload = ByteBuffer.allocate(nonce.length + encrypted.length)
                    .put(nonce)
                    .put(encrypted)
                    .array();

            return CIPHERTEXT_ENCODER.encodeToString(payload);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(
                    "The " + TRANSFORMATION + " cipher is not usable with the configured key.", e);
        }
    }

    @Override
    public String decrypt(String ciphertext, String associatedData) {
        Objects.requireNonNull(ciphertext, "The ciphertext must not be null.");
        Objects.requireNonNull(associatedData, "The associated data must not be null.");

        byte[] payload = decode(ciphertext);
        if (payload == null) {
            return null;
        }

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, secretKey,
                    new GCMParameterSpec(TAG_LENGTH_BITS, payload, 0, NONCE_LENGTH_BYTES));
            cipher.updateAAD(associatedData.getBytes(StandardCharsets.UTF_8));

            byte[] plaintext = cipher.doFinal(payload, NONCE_LENGTH_BYTES, payload.length - NONCE_LENGTH_BYTES);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    private static byte[] decode(String ciphertext) {
        byte[] payload;
        try {
            payload = CIPHERTEXT_DECODER.decode(ciphertext);
        } catch (IllegalArgumentException e) {
            return null;
        }

        return payload.length <= NONCE_LENGTH_BYTES + TAG_LENGTH_BITS / 8 ? null : payload;
    }

    private static SecretKey deriveKey(String secretEncryptionKey) {
        HKDFBytesGenerator keyDerivation = new HKDFBytesGenerator(new SHA256Digest());
        keyDerivation.init(new HKDFParameters(
                secretEncryptionKey.getBytes(StandardCharsets.UTF_8),
                null,
                KEY_DERIVATION_INFO.getBytes(StandardCharsets.UTF_8)));

        byte[] key = new byte[KEY_LENGTH_BYTES];
        keyDerivation.generateBytes(key, 0, key.length);

        return new SecretKeySpec(key, KEY_ALGORITHM);
    }
}
