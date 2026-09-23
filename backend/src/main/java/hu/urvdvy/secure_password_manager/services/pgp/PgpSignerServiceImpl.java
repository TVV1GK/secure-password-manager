package hu.urvdvy.secure_password_manager.services.pgp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.Objects;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPLiteralDataGenerator;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSecretKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder;
import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class PgpSignerServiceImpl implements PgpSignerService {

    private final PGPSecretKey signingKey;
    private final PgpProperties pgpProperties;

    @Override
    public String signAndArmor(String payload, String fileName) throws PGPException, IOException {
        Objects.requireNonNull(payload, "Payload must not be null");
        Objects.requireNonNull(fileName, "File name must not be null");

        PGPPrivateKey privateKey = signingKey.extractPrivateKey(
                new JcePBESecretKeyDecryptorBuilder()
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                        .build(pgpProperties.signingKeyPassphrase().toCharArray()));
        PGPPublicKey publicKey = signingKey.getPublicKey();

        PGPSignatureGenerator signatureGenerator = new PGPSignatureGenerator(
                new JcaPGPContentSignerBuilder(publicKey.getAlgorithm(), HashAlgorithmTags.SHA256)
                        .setProvider(BouncyCastleProvider.PROVIDER_NAME),
                publicKey);
        signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, privateKey);

        PGPSignatureSubpacketGenerator hashedSubpackets = new PGPSignatureSubpacketGenerator();
        hashedSubpackets.setSignatureCreationTime(false, new Date());
        signatureGenerator.setHashedSubpackets(hashedSubpackets.generate());

        byte[] payloadBytes = payload.getBytes(StandardCharsets.UTF_8);
        signatureGenerator.update(payloadBytes);

        ByteArrayOutputStream messageBytes = new ByteArrayOutputStream();
        try (ArmoredOutputStream armoredOut = new ArmoredOutputStream(messageBytes)) {
            signatureGenerator.generateOnePassVersion(false).encode(armoredOut);

            PGPLiteralDataGenerator literalGenerator = new PGPLiteralDataGenerator();
            try (var literalOut = literalGenerator.open(
                    armoredOut,
                    PGPLiteralData.BINARY,
                    fileName,
                    payloadBytes.length,
                    new Date())) {
                literalOut.write(payloadBytes);
            }

            signatureGenerator.generate().encode(armoredOut);
        }

        return messageBytes.toString(StandardCharsets.UTF_8);
    }

    @Override
    public String getArmoredPublicKey() throws PGPException, IOException {
        PGPSecretKeyRing ring = new PGPSecretKeyRing(signingKey.getEncoded(),
                new JcaKeyFingerprintCalculator());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (ArmoredOutputStream armoredOut = new ArmoredOutputStream(out)) {
            ring.toCertificate().encode(armoredOut);
        }
        return out.toString(StandardCharsets.UTF_8);
    }
}
