package hu.urvdvy.secure_password_manager.services.login;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.agreement.srp.SRP6Client;
import org.bouncycastle.crypto.agreement.srp.SRP6VerifierGenerator;
import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;

public class SrpServerExchangeTest {

    private static final SRP6GroupParameters GROUP = new SrpConfig().srp6GroupParameters();
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final Duration LOGIN_TIMEOUT = Duration.ofMinutes(15);

    private static final String IDENTITY = "someone@example.com";
    private static final byte[] IDENTITY_BYTES = IDENTITY.getBytes(StandardCharsets.UTF_8);
    private static final byte[] PASSWORD = "correct horse battery staple".getBytes(StandardCharsets.UTF_8);
    private static final byte[] OTHER_PASSWORD = "correct horse battery staple_".getBytes(StandardCharsets.UTF_8);

    @Test
    public void completesAnExchangeWithABouncyCastleClient() throws Exception {
        byte[] salt = newSalt();
        SrpServerExchange exchange = exchangeFor(salt, PASSWORD, true);
        ClientHalf client = prove(salt, PASSWORD, exchange.getServerPublicValue());

        BigInteger serverEvidence = exchange.complete(client.publicValue(), client.evidence());

        assertTrue(client.client().verifyServerEvidenceMessage(serverEvidence),
                "An independent Bouncy Castle client has to accept the server evidence message of a correct exchange.");
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void refusesAnEvidenceMessageThatDoesNotProveThePassword() throws Exception {
        byte[] salt = newSalt();
        SrpServerExchange exchange = exchangeFor(salt, PASSWORD, true);
        ClientHalf client = prove(salt, OTHER_PASSWORD, exchange.getServerPublicValue());

        assertThrows(CryptoException.class, () -> exchange.complete(client.publicValue(), client.evidence()),
                "A client that proved another password must not be answered with the server evidence message.");
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void refusesACorrectProofForAnIdentityThatDoesNotExist() throws Exception {
        byte[] salt = newSalt();
        SrpServerExchange exchange = exchangeFor(salt, PASSWORD, false);
        ClientHalf client = prove(salt, PASSWORD, exchange.getServerPublicValue());

        assertThrows(CryptoException.class, () -> exchange.complete(client.publicValue(), client.evidence()),
                "A mock exchange must fail even when the client proved the password of the account it named.");
    }

    @Test
    public void survivesTheRoundTripSpringSessionJdbcPutsItThrough() throws Exception {
        byte[] salt = newSalt();
        SrpServerExchange exchange = exchangeFor(salt, PASSWORD, true);
        BigInteger publicValue = exchange.getServerPublicValue();

        SrpServerExchange restored = roundTrip(exchange);

        assertEquals(publicValue, restored.getServerPublicValue(),
                "The public value the client already received must not change when the exchange is rebuilt.");
        assertEquals(exchange.getVerifier(), restored.getVerifier(),
                "The verifier the exchange challenges with must survive the session.");
        assertEquals(IDENTITY, restored.getIdentity(),
                "The identity must survive the session, the login looks the account up by it after the exchange.");
        assertTrue(restored.isKnownIdentity(),
                "The exchange must still know that the identity it was started for exists.");

        ClientHalf client = prove(salt, PASSWORD, publicValue);

        assertTrue(client.client().verifyServerEvidenceMessage(restored.complete(client.publicValue(), client.evidence())),
                "An exchange read back from the session must still complete, which is why its state lives here at all.");
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void refusesAClientPublicValueThatIsZeroModuloTheModulus() throws Exception {
        SrpServerExchange exchange = exchangeFor(newSalt(), PASSWORD, true);

        assertThrows(CryptoException.class, () -> exchange.complete(GROUP.getN(), BigInteger.ONE),
                "A public value of zero modulo N carries no secret and must be refused.");
    }

    @Test
    public void refusesAnExchangeThatWaitedLongerThanItsWindow() {
        Instant now = Instant.now();

        assertFalse(exchangeExpiringAt(now.plus(Duration.ofMinutes(14))).hasTimedOut(),
                "An exchange inside its window must still be usable.");
        assertTrue(exchangeExpiringAt(now.minus(Duration.ofMinutes(1))).hasTimedOut(),
                "An exchange that waited longer than its window must be refused, the HTTP session outlives it by far.");
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void refusesToCompleteAnExchangeThatWaitedLongerThanItsWindow() throws Exception {
        byte[] salt = newSalt();
        SrpServerExchange exchange = new SrpServerExchange(
                IDENTITY, GROUP, verifierFor(salt, PASSWORD), true, Instant.now().minus(Duration.ofSeconds(1)));
        ClientHalf client = prove(salt, PASSWORD, exchange.getServerPublicValue());

        assertThrows(CryptoException.class, () -> exchange.complete(client.publicValue(), client.evidence()),
                "A stale exchange must not complete, not even for a client that proved the password.");
    }

    @Test
    public void aFreshExchangeHasNotTimedOut() {
        assertFalse(exchangeFor(newSalt(), PASSWORD, true).hasTimedOut(),
                "An exchange that was just started must be usable.");
    }

    private static byte[] newSalt() {
        byte[] salt = new byte[32];
        SECURE_RANDOM.nextBytes(salt);

        return salt;
    }

    private static BigInteger verifierFor(byte[] salt, byte[] password) {
        SRP6VerifierGenerator generator = new SRP6VerifierGenerator();
        generator.init(GROUP, SrpConfig.newDigest());

        return generator.generateVerifier(salt, IDENTITY_BYTES, password);
    }

    private static SrpServerExchange exchangeFor(byte[] salt, byte[] password, boolean knownIdentity) {
        return new SrpServerExchange(
                IDENTITY, GROUP, verifierFor(salt, password), knownIdentity, Instant.now().plus(LOGIN_TIMEOUT));
    }

    private static SrpServerExchange exchangeExpiringAt(Instant expiresAt) {
        return new SrpServerExchange(IDENTITY, GROUP, verifierFor(newSalt(), PASSWORD), true, expiresAt);
    }

    private static ClientHalf prove(byte[] salt, byte[] password, BigInteger serverPublicValue) throws CryptoException {
        SRP6Client client = new SRP6Client();
        client.init(GROUP, SrpConfig.newDigest(), SECURE_RANDOM);

        BigInteger publicValue = client.generateClientCredentials(salt, IDENTITY_BYTES, password);
        client.calculateSecret(serverPublicValue);

        return new ClientHalf(publicValue, client.calculateClientEvidenceMessage(), client);
    }

    private static SrpServerExchange roundTrip(SrpServerExchange exchange) throws IOException, ClassNotFoundException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(exchange);
        }

        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            return (SrpServerExchange) in.readObject();
        }
    }

    private record ClientHalf(BigInteger publicValue, BigInteger evidence, SRP6Client client) {
    }
}
