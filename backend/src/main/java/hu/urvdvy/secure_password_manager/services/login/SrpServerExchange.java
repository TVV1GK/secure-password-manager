package hu.urvdvy.secure_password_manager.services.login;

import java.io.Serial;
import java.io.Serializable;
import java.math.BigInteger;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Objects;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.agreement.srp.SRP6Server;
import org.bouncycastle.crypto.agreement.srp.SRP6Util;
import org.bouncycastle.crypto.params.SRP6GroupParameters;

import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;
import lombok.AccessLevel;
import lombok.Getter;

@Getter
public final class SrpServerExchange implements Serializable {

    @Serial
    @Getter(AccessLevel.NONE)
    private static final long serialVersionUID = 1L;

    @Getter(AccessLevel.NONE)
    public static final String SESSION_ATTRIBUTE = "srp.login.srpServerExchange";

    @Getter(AccessLevel.NONE)
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    @Getter(AccessLevel.NONE)
    private final BigInteger serverPrivateValue;

    private final String identity;
    private final BigInteger modulus;
    private final BigInteger generator;
    private final BigInteger verifier;
    private final boolean knownIdentity;
    private final Instant expiresAt;

    public SrpServerExchange(
            String identity,
            SRP6GroupParameters group,
            BigInteger verifier,
            boolean knownIdentity,
            Instant expiresAt) {
        Objects.requireNonNull(identity, "The identity must be provided.");
        Objects.requireNonNull(group, "The SRP-6a group must be agreed in advance.");
        Objects.requireNonNull(verifier, "The SRP-6a exchange must carry the verifier of the account.");

        this.serverPrivateValue = SRP6Util.generatePrivateValue(
                SrpConfig.newDigest(), group.getN(), group.getG(), SECURE_RANDOM);
        this.identity = identity;
        this.modulus = group.getN();
        this.generator = group.getG();
        this.verifier = verifier;
        this.knownIdentity = knownIdentity;
        this.expiresAt = expiresAt;
    }

    public BigInteger getServerPublicValue() {
        return getServer().generateServerCredentials();
    }

    public BigInteger complete(BigInteger clientPublicValue, BigInteger clientEvidence) throws CryptoException {
        Objects.requireNonNull(clientPublicValue, "The client public value must be provided.");
        Objects.requireNonNull(clientEvidence, "The client evidence message must be provided.");

        if (hasTimedOut()) {
            throw new CryptoException("The SRP-6a exchange has timed out.");
        }

        SRP6Server server = getServer();
        server.calculateSecret(clientPublicValue);

        boolean evidenceProvesThePassword = server.verifyClientEvidenceMessage(clientEvidence);
        if (!knownIdentity || !evidenceProvesThePassword) {
            throw new CryptoException("The client evidence message does not prove the password.");
        }

        return server.calculateServerEvidenceMessage();
    }

    public boolean hasTimedOut() {
        return expiresAt.isBefore(Instant.now());
    }

    private SRP6Server getServer() {
        SRP6Server server = new ReproducedPrivateValueSRP6Server(serverPrivateValue);
        server.init(modulus, generator, verifier, SrpConfig.newDigest(), SECURE_RANDOM);
        server.generateServerCredentials();

        return server;
    }

    private static final class ReproducedPrivateValueSRP6Server extends SRP6Server {

        private final BigInteger privateValue;

        private ReproducedPrivateValueSRP6Server(BigInteger privateValue) {
            this.privateValue = privateValue;
        }

        @Override
        protected BigInteger selectPrivateValue() {
            return privateValue;
        }
    }
}
