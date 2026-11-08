package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Base64;
import java.util.NoSuchElementException;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRingCollection;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;

@Configuration
public class PgpSecretKeyConfig {

    private static final String BASE64_SOURCE = "spm.pgp.secret-key-base64";

    @Bean
    public PGPSecretKey pgpSecretKey(PgpProperties pgpProperties) throws IOException, PGPException {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }

        String source;
        PGPSecretKey secretKey;

        if (pgpProperties.secretKeyBase64() != null) {
            source = BASE64_SOURCE;
            secretKey = loadSecretKey(decodeBase64(pgpProperties.secretKeyBase64()));
        } else {
            Path keyPath = Path.of(pgpProperties.secretKeyFilePath());
            source = keyPath.toString();
            secretKey = loadSecretKey(keyPath);
        }
        verifyPassphrase(source, secretKey, pgpProperties.secretKeyPassphrase());

        return secretKey;
    }

    private static byte[] decodeBase64(String value) {
        try {
            return Base64.getMimeDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("The value of " + BASE64_SOURCE + " is not valid Base64.", e);
        }
    }

    private PGPSecretKey loadSecretKey(byte[] keyBytes) throws IOException, PGPException {
        try (InputStream in = PGPUtil.getDecoderStream(new ByteArrayInputStream(keyBytes))) {
            return readFirstSecretKey(in);
        } catch (NoSuchElementException e) {
            throw new NoSuchElementException("The value of " + BASE64_SOURCE + " contains no secret key.", e);
        } catch (IOException e) {
            throw new IOException("Unable to read the PGP secret key from " + BASE64_SOURCE + ".", e);
        } catch (PGPException e) {
            throw new PGPException("Unable to read the PGP secret key from " + BASE64_SOURCE + ".", e);
        }
    }

    private PGPSecretKey loadSecretKey(Path keyPath) throws IOException, PGPException {
        try (InputStream in = PGPUtil.getDecoderStream(Files.newInputStream(keyPath))) {
            return readFirstSecretKey(in);
        } catch (NoSuchElementException e) {
            throw new NoSuchElementException("The PGP secret key file " + keyPath + " contains no secret key.", e);
        } catch (NoSuchFileException e) {
            throw new NoSuchFileException(keyPath.toAbsolutePath().toString(), null,
                    "The PGP secret key file does not exist.");
        } catch (IOException e) {
            throw new IOException("Unable to read the PGP secret key from " + keyPath + ".", e);
        } catch (PGPException e) {
            throw new PGPException("Unable to read the PGP secret key from " + keyPath + ".", e);
        }
    }

    private static PGPSecretKey readFirstSecretKey(InputStream in) throws IOException, PGPException {
        PGPSecretKeyRingCollection keyRings = new PGPSecretKeyRingCollection(in, new JcaKeyFingerprintCalculator());
        return keyRings.getKeyRings().next().getSecretKey();
    }

    private void verifyPassphrase(String source, PGPSecretKey secretKey, String secretKeyPassphrase)
            throws PGPException {
        try {
            secretKey.extractPrivateKey(new JcePBESecretKeyDecryptorBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(secretKeyPassphrase.toCharArray()));
        } catch (PGPException e) {
            throw new PGPException("Unable to unlock the PGP secret key from " + source
                    + " with the configured passphrase.", e);
        }
    }
}
