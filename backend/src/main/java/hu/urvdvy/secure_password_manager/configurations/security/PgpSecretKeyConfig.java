package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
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

    @Bean
    public PGPSecretKey pgpSecretKey(PgpProperties pgpProperties) throws IOException, PGPException {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }

        Path keyPath = Path.of(pgpProperties.secretKeyFilePath());
        PGPSecretKey secretKey = loadSecretKey(keyPath);
        verifyPassphrase(keyPath, secretKey, pgpProperties.secretKeyPassphrase());

        return secretKey;
    }

    private PGPSecretKey loadSecretKey(Path keyPath) throws IOException, PGPException {
        try (InputStream in = PGPUtil.getDecoderStream(Files.newInputStream(keyPath))) {
            PGPSecretKeyRingCollection keyRings = new PGPSecretKeyRingCollection(
                    in, new JcaKeyFingerprintCalculator());
            return keyRings.getKeyRings().next().getSecretKey();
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

    private void verifyPassphrase(Path keyPath, PGPSecretKey secretKey, String secretKeyPassphrase)
            throws PGPException {
        try {
            secretKey.extractPrivateKey(new JcePBESecretKeyDecryptorBuilder()
                    .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                    .build(secretKeyPassphrase.toCharArray()));
        } catch (PGPException e) {
            throw new PGPException("Unable to unlock the PGP secret key from " + keyPath
                    + " with the configured passphrase.", e);
        }
    }
}
