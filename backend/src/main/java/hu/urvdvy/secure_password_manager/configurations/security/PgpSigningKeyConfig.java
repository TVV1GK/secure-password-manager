package hu.urvdvy.secure_password_manager.configurations.security;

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
            @Value("${spm.pgp.signing-key-passphrase}") String signingKeyPassphrase)
            throws IOException, PGPException, NoSuchAlgorithmException, NoSuchProviderException, PGPException {
        return pgpSigningKey(environment, signingKeyFile, DEFAULT_FILE_PATH, signingKeyPassphrase);
    }

    PGPSecretKey pgpSigningKey(
            Environment environment,
            String signingKeyFile,
            String defaultSigningKeyFile,
            String signingKeyPassphrase)
            throws IOException, PGPException, NoSuchAlgorithmException, NoSuchProviderException, PGPException {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }

        Path defaultKeyPath = Path.of(defaultSigningKeyFile);
        Path keyPath = signingKeyFile == null || signingKeyFile.isBlank()
                ? (Files.exists(defaultKeyPath) ? defaultKeyPath : null)
                : Path.of(signingKeyFile);

        if (keyPath != null && Files.exists(keyPath)) {
            return loadSigningKey(keyPath);
        }

        PGPSecretKey generatedKey = generateSigningKey(signingKeyPassphrase, USER_ID);

        try {
            keyPath = keyPath == null ? defaultKeyPath : keyPath;
            Files.createDirectories(keyPath.toAbsolutePath().getParent());
        } catch (IOException e) {
            throw new IOException("Unable to create the directory for the PGP signing key.", e);
        }
        persistSigningKey(keyPath, generatedKey);

        return generatedKey;
    }

    private PGPSecretKey loadSigningKey(Path keyPath) throws IOException, PGPException {
        try {
            byte[] keyBytes = Files.readAllBytes(keyPath);
            PGPSecretKeyRingCollection keyRings = new PGPSecretKeyRingCollection(
                    keyBytes, new JcaKeyFingerprintCalculator());
            return keyRings.getKeyRings().next().getSecretKey();
        } catch (NoSuchElementException e) {
            throw new NoSuchElementException("The PGP signing key file contains no secret key.", e);
        } catch (IOException e) {
            throw new IOException("Unable to read the PGP signing key from " + keyPath + ".", e);
        } catch (PGPException e) {
            throw new PGPException("Unable to read the PGP signing key from " + keyPath + ".", e);
        }
    }

    public static PGPSecretKey generateSigningKey(String signingKeyPassphrase, String userId)
            throws NoSuchAlgorithmException, NoSuchProviderException, PGPException {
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
            throw new NoSuchAlgorithmException(KEY_PAIR_GENERATOR_ALGORITHM + " algorithm is not available.", e);
        } catch (NoSuchProviderException e) {
            throw new NoSuchProviderException("BouncyCastle provider is not available.");
        } catch (PGPException e) {
            throw new PGPException("Failed to generate a PGP signing key.", e);
        }
    }

    private void persistSigningKey(Path keyPath, PGPSecretKey signingKey)
            throws IOException, PGPException {
        try {
            PGPSecretKeyRing ring = new PGPSecretKeyRing(signingKey.getEncoded(),
                    new JcaKeyFingerprintCalculator());
            Files.write(keyPath, ring.getEncoded());
        } catch (IOException e) {
            throw new IOException("Unable to write the PGP signing key to " + keyPath + ".", e);
        } catch (PGPException e) {
            throw new PGPException("Unable to write the PGP signing key to " + keyPath + ".", e);
        }
    }
}
