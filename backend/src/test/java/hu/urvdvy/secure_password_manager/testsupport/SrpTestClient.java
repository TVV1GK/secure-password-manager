package hu.urvdvy.secure_password_manager.testsupport;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

import java.security.SecureRandom;
import java.util.function.Predicate;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.agreement.srp.SRP6Client;
import org.bouncycastle.crypto.agreement.srp.SRP6VerifierGenerator;
import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.bouncycastle.util.encoders.Hex;

import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import lombok.AccessLevel;
import lombok.NoArgsConstructor;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class SrpTestClient {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final SRP6GroupParameters GROUP = new SrpConfig().srp6GroupParameters();

    public static Credentials generateCredentials(String identity, String authSecret) {
        byte[] salt = new byte[SrpConfig.SALT_HEX_LENGTH / 2];
        SECURE_RANDOM.nextBytes(salt);

        SRP6VerifierGenerator generator = new SRP6VerifierGenerator();
        generator.init(GROUP, SrpConfig.newDigest());
        BigInteger verifier = generator.generateVerifier(
                salt,
                identity.getBytes(StandardCharsets.UTF_8),
                authSecret.getBytes(StandardCharsets.UTF_8));

        return new Credentials(Hex.toHexString(salt), HexUtil.toHex(verifier, SrpConfig.GROUP_HEX_LENGTH));
    }

    public static Proof respond(String identity, String saltHex, String authSecret, String serverPublicValueHex)
            throws CryptoException {
        SRP6Client client = new SRP6Client();
        client.init(GROUP, SrpConfig.newDigest(), SECURE_RANDOM);

        BigInteger clientPublicValue = client.generateClientCredentials(
                Hex.decodeStrict(saltHex),
                identity.getBytes(StandardCharsets.UTF_8),
                authSecret.getBytes(StandardCharsets.UTF_8));
        client.calculateSecret(HexUtil.toBigInteger(serverPublicValueHex));
        BigInteger clientEvidence = client.calculateClientEvidenceMessage();

        return new Proof(
                HexUtil.toHex(clientPublicValue, SrpConfig.GROUP_HEX_LENGTH),
                HexUtil.toHex(clientEvidence, SrpConfig.EVIDENCE_HEX_LENGTH),
                (serverEvidenceHex) -> {
                    try {
                        return client.verifyServerEvidenceMessage(HexUtil.toBigInteger(serverEvidenceHex));
                    } catch (CryptoException e) {
                        return false;
                    }
                });
    }

    public record Credentials(

            String salt,
            String verifier
    ) {
    }

    public record Proof(

            String clientPublicValue,
            String clientEvidenceMessage,
            Predicate<String> serverEvidenceVerifier
    ) {
        public Boolean verifyServer(String serverEvidenceMessageHex) {
            return serverEvidenceMessageHex != null &&
                    !serverEvidenceMessageHex.isEmpty() &&
                    serverEvidenceVerifier().test(serverEvidenceMessageHex);
        }
    }
}
