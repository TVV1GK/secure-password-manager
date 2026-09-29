package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPObjectFactory;
import org.bouncycastle.openpgp.PGPOnePassSignature;
import org.bouncycastle.openpgp.PGPOnePassSignatureList;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureList;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentVerifierBuilderProvider;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;
import hu.urvdvy.secure_password_manager.services.pgp.PgpSignerService;
import hu.urvdvy.secure_password_manager.services.pgp.PgpSignerServiceImpl;

public class PgpModulusSignerTest {

    private static final String USER_ID = "secure-password-manager-test";
    private static final String PASSPHRASE = "correct-horse-battery-staple";

    private PGPSecretKey signingKey;
    private PgpSignerService signer;

    @BeforeAll
    public static void registerBouncyCastle() {
        if (java.security.Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            java.security.Security.addProvider(new BouncyCastleProvider());
        }
    }

    @BeforeEach
    public void setUp() throws Exception {
        signingKey = PgpTestKeys.generateSigningKey(PASSPHRASE, USER_ID);
        signer = new PgpSignerServiceImpl(signingKey, new PgpProperties("unused-signing-key.asc", PASSPHRASE));
    }

    @Test
    public void signAndArmorProducesVerifiableSignedMessage() throws Exception {
        String payload = """
                {"modulus":"deadbeef","generator":"02","hashAlgorithm":"SHA-256","bits":2048}""";

        String armored = signer.signAndArmor(payload, "modulus.json");

        assertTrue(armored.startsWith("-----BEGIN PGP MESSAGE-----"),
                "Expected an armored PGP message.");

        PGPOnePassSignature onePassSignature = null;
        PGPLiteralData literalData = null;
        PGPSignatureList signatureList = null;

        PGPObjectFactory factory = new PGPObjectFactory(
                PGPUtil.getDecoderStream(new ByteArrayInputStream(armored.getBytes(StandardCharsets.UTF_8))),
                new JcaKeyFingerprintCalculator());
        Object object;
        while ((object = factory.nextObject()) != null) {

            switch (object) {
                case PGPOnePassSignatureList list -> onePassSignature = list.get(0);
                case PGPLiteralData data -> literalData = data;
                case PGPSignatureList list -> signatureList = list;
                default -> {
                }
            }
        }

        assertNotNull(onePassSignature, "The message must contain a one-pass signature.");
        assertNotNull(literalData, "The message must contain literal data.");
        assertNotNull(signatureList, "The message must contain a signature.");

        if (onePassSignature == null || literalData == null || signatureList == null) {
            throw new IllegalStateException("one pass signature, literal data or signature list is null.");
        }

        byte[] signedData = literalData.getInputStream().readAllBytes();
        assertEquals(payload, new String(signedData, StandardCharsets.UTF_8),
                "The literal payload must be unchanged.");

        PGPSignature signature = signatureList.get(0);
        PGPPublicKey publicKey = findPublicKey(signer.getArmoredPublicKey(), signature.getKeyID());
        assertNotNull(publicKey, "The signature must be issued by the signer's key.");

        onePassSignature.init(
                new JcaPGPContentVerifierBuilderProvider().setProvider("BC"),
                publicKey);
        onePassSignature.update(signedData);
        assertTrue(onePassSignature.verify(signature), "The signature must verify.");
    }

    @Test
    public void signAndArmorPreservesTheSuppliedFileName() throws Exception {
        String armored = signer.signAndArmor("payload", "custom-name.txt");

        PGPLiteralData literalData = null;
        PGPObjectFactory factory = new PGPObjectFactory(
                PGPUtil.getDecoderStream(new ByteArrayInputStream(armored.getBytes(StandardCharsets.UTF_8))),
                new JcaKeyFingerprintCalculator());
        Object object;
        while ((object = factory.nextObject()) != null) {
            if (object instanceof PGPLiteralData data) {
                literalData = data;
            }
        }

        assertNotNull(literalData, "The message must contain literal data.");
        assertEquals("custom-name.txt", literalData != null ? literalData.getFileName() : null);
    }

    @Test
    public void signAndArmorProducesDifferentOutputForDifferentPayloads() throws Exception {
        String first = signer.signAndArmor("payload-one", "file.txt");
        String second = signer.signAndArmor("payload-two", "file.txt");

        assertNotEquals(first, second);
    }

    @Test
    public void signAndArmorThrowsApiExceptionWhenThePassphraseIsWrong() {
        PgpSignerServiceImpl signerWithAWrongPassphrase = new PgpSignerServiceImpl(
                signingKey, new PgpProperties("unused-signing-key.asc", "the-wrong-passphrase"));

        PGPException exception = assertThrows(PGPException.class,
                () -> signerWithAWrongPassphrase.signAndArmor("payload", "file.txt"));
        assertTrue(exception.getMessage().contains("checksum mismatch"),
                "Expected message to contain 'checksum mismatch' but was: " + exception.getMessage());
    }

    @Test
    public void getArmoredPublicKeyReturnsAParseablePublicKeyRing() throws Exception {
        String armoredPublicKey = signer.getArmoredPublicKey();

        assertTrue(armoredPublicKey.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
                "Expected an armored public key block.");

        PGPObjectFactory factory = new PGPObjectFactory(
                PGPUtil.getDecoderStream(
                        new ByteArrayInputStream(armoredPublicKey.getBytes(StandardCharsets.UTF_8))),
                new JcaKeyFingerprintCalculator());

        assertTrue(factory.nextObject() instanceof PGPPublicKeyRing, "Expected a public key ring.");
    }

    private PGPPublicKey findPublicKey(String armoredPublicKey, long keyId) throws Exception {
        PGPObjectFactory factory = new PGPObjectFactory(
                PGPUtil.getDecoderStream(new ByteArrayInputStream(
                        armoredPublicKey.getBytes(StandardCharsets.UTF_8))),
                new JcaKeyFingerprintCalculator());
        Object object;
        while ((object = factory.nextObject()) != null) {
            if (object instanceof PGPPublicKeyRing ring) {
                PGPPublicKey key = ring.getPublicKey(keyId);
                if (key != null) {
                    return key;
                }
            }
        }
        return null;
    }
}
