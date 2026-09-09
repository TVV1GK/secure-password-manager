package hu.urvdvy.secure_password_manager.security;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Date;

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
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class PgpSignerService {

    private final PGPSecretKey signingKey;

    @Value("${spm.pgp.signing-key-passphrase:}")
    private String signingKeyPassphrase;

    public String signAndArmor(String payload, String fileName) {
        try {
            PGPPrivateKey privateKey = signingKey.extractPrivateKey(
                    new JcePBESecretKeyDecryptorBuilder()
                            .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                            .build(signingKeyPassphrase.toCharArray()));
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
        } catch (PGPException | IOException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                    "The server was unable to sign the message.", e);
        }
    }

    public String getArmoredPublicKey() {
        try {
            PGPSecretKeyRing ring = new PGPSecretKeyRing(signingKey.getEncoded(),
                    new JcaKeyFingerprintCalculator());
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (ArmoredOutputStream armoredOut = new ArmoredOutputStream(out)) {
                ring.toCertificate().encode(armoredOut);
            }
            return out.toString(StandardCharsets.UTF_8);
        } catch (IOException | PGPException _) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Unable to export the PGP public key.");
        }
    }
}
