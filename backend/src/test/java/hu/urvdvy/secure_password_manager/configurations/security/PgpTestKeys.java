package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Date;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyPacket;
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPKeyRingGenerator;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.operator.PGPDigestCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyEncryptorBuilder;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class PgpTestKeys {

    private static final int KEY_SIZE = 3072;

    public static PGPSecretKey generateSigningKey(String passphrase, String userId) throws Exception {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        keyPairGenerator.initialize(KEY_SIZE, new SecureRandom());
        KeyPair keyPair = keyPairGenerator.generateKeyPair();

        JcaPGPKeyPair pgpKeyPair = new JcaPGPKeyPair(
                PublicKeyPacket.VERSION_6, PublicKeyAlgorithmTags.RSA_GENERAL, keyPair, new Date());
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
                new JcaPGPContentSignerBuilder(pgpKeyPair.getPublicKey().getAlgorithm(), HashAlgorithmTags.SHA256)
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME),
                new JcePBESecretKeyEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256)
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(passphrase.toCharArray()));

        return keyRingGenerator.generateSecretKeyRing().getSecretKey();
    }

    public static void writeSigningKey(Path keyPath, PGPSecretKey signingKey, boolean armored) throws Exception {
        byte[] encoded = new PGPSecretKeyRing(signingKey.getEncoded(), new JcaKeyFingerprintCalculator())
                .getEncoded();

        if (!armored) {
            Files.write(keyPath, encoded);
            return;
        }
        try (OutputStream out = new ArmoredOutputStream(Files.newOutputStream(keyPath))) {
            out.write(encoded);
        } catch (IOException e) {
            throw new IOException("Unable to write the test PGP signing key to " + keyPath + ".", e);
        }
    }
}
