package hu.urvdvy.secure_password_manager.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.util.Date;
import java.util.NoSuchElementException;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyRingGenerator;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSecretKeyRingCollection;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.operator.PGPDigestCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyEncryptorBuilder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;

@Configuration
public class PgpSigningKeyConfig {

    private static final String DEFAULT_FILE_PATH = "pgp-signing-key.asc";
    private static final String KEY_PAIR_GENERATOR_ALGORITHM = "RSA";
    private static final int KEY_PAIR_GENERATOR_KEY_SIZE = 3072;
    private static final int KEY_PAIR_GENERATOR_ALGORITHM_FOR_PGP = PublicKeyAlgorithmTags.RSA_GENERAL;
    private static final String USER_ID = "secure-password-manager";

    @Bean
    public PGPSecretKey pgpSigningKey(
            Environment environment,
            @Value("${spm.pgp.signing-key-file:}") String signingKeyFile,
            @Value("${spm.pgp.signing-key-passphrase}") String signingKeyPassphrase) {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }

        Path keyPath = signingKeyFile == null || signingKeyFile.isBlank()
            ? (Files.exists(Path.of(DEFAULT_FILE_PATH)) ? Path.of(DEFAULT_FILE_PATH) : null)
            : Path.of(signingKeyFile);

        if (keyPath != null && Files.exists(keyPath)) {
            return loadSigningKey(keyPath);
        }

        if (environment.matchesProfiles("prod")) {
            throw new IllegalStateException(
                    "No PGP signing key is available. Create a new one and configure spm.pgp.signing-key-file in production.");
        }

        PGPSecretKey generatedKey = generateSigningKey(signingKeyPassphrase, USER_ID);

        try {
            keyPath = keyPath == null ? Path.of(DEFAULT_FILE_PATH) : keyPath;
            Files.createDirectories(keyPath.toAbsolutePath().getParent());
        } catch (IOException e) {
            throw new IllegalStateException("Unable to create the directory for the PGP signing key.", e);
        }
        persistSigningKey(keyPath, generatedKey);

        return generatedKey;
    }

    private PGPSecretKey loadSigningKey(Path keyPath) {
        try {
            byte[] keyBytes = Files.readAllBytes(keyPath);
            PGPSecretKeyRingCollection keyRings = new PGPSecretKeyRingCollection(
                    keyBytes, new JcaKeyFingerprintCalculator());
            return keyRings.getKeyRings().next().getSecretKey();
        } catch (NoSuchElementException e) {
            throw new IllegalStateException("The PGP signing key file contains no secret key.", e);
        } catch (IOException | PGPException e) {
            throw new IllegalStateException("Unable to read the PGP signing key from " + keyPath + ".", e);
        }
    }

    public static PGPSecretKey generateSigningKey(String signingKeyPassphrase, String userId) {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(
                    KEY_PAIR_GENERATOR_ALGORITHM,
                    BouncyCastleProvider.PROVIDER_NAME);
            keyPairGenerator.initialize(KEY_PAIR_GENERATOR_KEY_SIZE, new SecureRandom());
            KeyPair keyPair = keyPairGenerator.generateKeyPair();

            JcaPGPKeyPair pgpKeyPair = new JcaPGPKeyPair(
                    PublicKeyPacket.VERSION_6,
                    KEY_PAIR_GENERATOR_ALGORITHM_FOR_PGP,
                    keyPair,
                    new Date());
            PGPDigestCalculator checksumCalculator = new JcaPGPDigestCalculatorProviderBuilder()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build()
                .get(HashAlgorithmTags.SHA1);

            PGPKeyRingGenerator keyRingGenerator = new PGPKeyRingGenerator(
                    PGPSignature.POSITIVE_CERTIFICATION,
                    pgpKeyPair,
                    userId,
                    checksumCalculator,
                    null,
                    null,
                    new JcaPGPContentSignerBuilder(
                            pgpKeyPair.getPublicKey().getAlgorithm(), HashAlgorithmTags.SHA256)
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME),
                    new JcePBESecretKeyEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(signingKeyPassphrase.toCharArray()));

            return keyRingGenerator.generateSecretKeyRing().getSecretKey();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(KEY_PAIR_GENERATOR_ALGORITHM + " algorithm is not available.", e);
        } catch (NoSuchProviderException e) {
            throw new IllegalStateException("BouncyCastle provider is not available.", e);
        } catch (PGPException e) {
            throw new IllegalStateException("Failed to generate a PGP signing key.", e);
        }
    }

    private void persistSigningKey(Path keyPath, PGPSecretKey signingKey) {
        try {
            PGPSecretKeyRing ring = new PGPSecretKeyRing(signingKey.getEncoded(),
                    new JcaKeyFingerprintCalculator());
            Files.write(keyPath, ring.getEncoded());
        } catch (IOException | PGPException _) {
            throw new IllegalStateException("Unable to write the PGP signing key to " + keyPath + ".");
        }
    }
}
