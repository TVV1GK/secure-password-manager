package hu.urvdvy.android.secure_password_manager.core.crypto

import org.bouncycastle.crypto.CryptoException
import org.bouncycastle.crypto.agreement.srp.SRP6Server
import org.bouncycastle.crypto.digests.SHA256Digest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class SrpClientTest {

    private val secureRandom = SecureRandom()
    private val client = SrpClient(secureRandom)
    private val salt = ByteArray(SrpClient.SALT_BYTES).also(secureRandom::nextBytes)
    private val authSecret = ByteArray(32).also(secureRandom::nextBytes)

    private fun newServer(verifierHex: String): Pair<SRP6Server, String> {
        val server = SRP6Server().apply {
            init(SrpClient.GROUP, HexUtil.toBigInteger(verifierHex), SHA256Digest(), secureRandom)
        }
        val serverPublicValue = server.generateServerCredentials()
        return server to HexUtil.toHex(serverPublicValue, SrpClient.GROUP_HEX_LENGTH)
    }

    @Test
    fun createsAFixedWidthVerifier() {
        val verifier = client.createVerifier(IDENTITY, salt, authSecret)

        assertEquals(SrpClient.GROUP_HEX_LENGTH, verifier.length)
    }

    @Test
    fun createsADeterministicVerifier() {
        assertEquals(
            client.createVerifier(IDENTITY, salt, authSecret),
            client.createVerifier(IDENTITY, salt, authSecret),
        )
    }

    @Test
    fun bindsTheVerifierToTheIdentity() {
        assertNotEquals(
            client.createVerifier(IDENTITY, salt, authSecret),
            client.createVerifier("other@example.com", salt, authSecret),
        )
    }

    @Test
    fun rejectsASaltOfTheWrongSize() {
        assertThrows(IllegalArgumentException::class.java) {
            client.createVerifier(IDENTITY, ByteArray(SrpClient.SALT_BYTES - 1), authSecret)
        }
        assertThrows(IllegalArgumentException::class.java) {
            client.createVerifier(IDENTITY, ByteArray(SrpClient.SALT_BYTES + 1), authSecret)
        }
    }

    @Test
    fun completesAHandshakeWithAMatchingServer() {
        val (server, serverPublicValueHex) = newServer(
            client.createVerifier(
                IDENTITY,
                salt,
                authSecret
            )
        )

        val proof = client.respond(IDENTITY, salt, authSecret, serverPublicValueHex)

        assertEquals(SrpClient.GROUP_HEX_LENGTH, proof.clientPublicValueHex.length)
        assertEquals(SrpClient.EVIDENCE_HEX_LENGTH, proof.clientEvidenceMessageHex.length)

        server.calculateSecret(HexUtil.toBigInteger(proof.clientPublicValueHex))
        assertTrue(server.verifyClientEvidenceMessage(HexUtil.toBigInteger(proof.clientEvidenceMessageHex)))

        val serverEvidence = server.calculateServerEvidenceMessage()
        assertTrue(proof.verifyServer(HexUtil.toHex(serverEvidence, SrpClient.EVIDENCE_HEX_LENGTH)))
    }

    @Test
    fun failsTheHandshakeWithAWrongSecret() {
        val (server, serverPublicValueHex) = newServer(
            client.createVerifier(
                IDENTITY,
                salt,
                authSecret
            )
        )
        val wrongSecret = authSecret.copyOf().also { bytes -> bytes[0] = (bytes[0] + 1).toByte() }

        val proof = client.respond(IDENTITY, salt, wrongSecret, serverPublicValueHex)

        server.calculateSecret(HexUtil.toBigInteger(proof.clientPublicValueHex))
        assertFalse(server.verifyClientEvidenceMessage(HexUtil.toBigInteger(proof.clientEvidenceMessageHex)))
    }

    @Test
    fun usesAFreshValueForEveryResponse() {
        val verifier = client.createVerifier(IDENTITY, salt, authSecret)
        val (_, serverPublicValueHex) = newServer(verifier)

        val first = client.respond(IDENTITY, salt, authSecret, serverPublicValueHex)
        val second = client.respond(IDENTITY, salt, authSecret, serverPublicValueHex)

        assertNotEquals(first.clientPublicValueHex, second.clientPublicValueHex)
    }

    @Test
    fun rejectsAServerEvidenceThatDoesNotMatch() {
        val (_, serverPublicValueHex) = newServer(client.createVerifier(IDENTITY, salt, authSecret))

        val proof = client.respond(IDENTITY, salt, authSecret, serverPublicValueHex)

        assertFalse(proof.verifyServer("0".repeat(SrpClient.EVIDENCE_HEX_LENGTH)))
    }

    @Test
    fun rejectsMissingOrMalformedServerEvidence() {
        val (_, serverPublicValueHex) = newServer(client.createVerifier(IDENTITY, salt, authSecret))

        val proof = client.respond(IDENTITY, salt, authSecret, serverPublicValueHex)

        assertFalse(proof.verifyServer(null))
        assertFalse(proof.verifyServer(""))
        assertFalse(proof.verifyServer("   "))
        assertFalse(proof.verifyServer("not hex"))
    }

    @Test
    fun rejectsAMalformedServerPublicValue() {
        assertThrows(CryptoException::class.java) {
            client.respond(IDENTITY, salt, authSecret, "not hex")
        }
    }

    private companion object {
        const val IDENTITY = "test@example.com"
    }
}
