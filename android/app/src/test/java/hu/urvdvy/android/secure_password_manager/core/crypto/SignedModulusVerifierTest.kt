package hu.urvdvy.android.secure_password_manager.core.crypto

import hu.urvdvy.android.secure_password_manager.testsupport.PgpTestSigner
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

class SignedModulusVerifierTest {

    private val verifier = SignedModulusVerifier(
        PgpVerifier(PgpTestSigner.certificate()),
        Json { ignoreUnknownKeys = true })

    private fun payload(
        modulus: String = HexUtil.toHex(SrpClient.GROUP.n, SrpClient.GROUP_HEX_LENGTH),
        generator: String = SrpClient.GROUP.g.toString(16),
        hashAlgorithm: String = SrpClient.HASH_ALGORITHM,
        bits: Int = SrpClient.GROUP.n.bitLength(),
        groupHexLength: Int = SrpClient.GROUP_HEX_LENGTH,
        saltHexLength: Int = SrpClient.SALT_HEX_LENGTH,
        evidenceHexLength: Int = SrpClient.EVIDENCE_HEX_LENGTH,
    ) = """
        {
          "modulus": "$modulus",
          "generator": "$generator",
          "hashAlgorithm": "$hashAlgorithm",
          "bits": $bits,
          "groupHexLength": $groupHexLength,
          "saltHexLength": $saltHexLength,
          "evidenceHexLength": $evidenceHexLength
        }
    """.trimIndent()

    private fun assertRejected(payload: String, expectedMessage: String) {
        val exception = assertThrows(SignedModulusException::class.java) {
            verifier.verify(PgpTestSigner.sign(payload))
        }
        assertEquals(expectedMessage, exception.message)
    }

    @Test
    fun rejectsTheExpectedGroupWhenItIsNotSignedByThePinnedKey() {
        val exception = assertThrows(SignedModulusException::class.java) {
            verifier.verify(PgpTestSigner.sign(payload(), PgpTestSigner.generateKeyPair()))
        }

        assertEquals(NOT_PINNED, exception.message)
        assertTrue(exception.cause is PgpVerificationException)
    }

    @Test
    fun acceptsTheExpectedGroupSignedByThePinnedKey() {
        verifier.verify(PgpTestSigner.sign(payload()))
    }

    @Test
    fun ignoresUnknownFields() {
        verifier.verify(
            PgpTestSigner.sign(
                payload().replace(
                    "{",
                    """{ "test": "abc", """
                )
            )
        )
    }

    @Test
    fun rejectsADifferentModulus() {
        assertRejected(
            payload(modulus = SrpClient.GROUP.n.subtract(BigInteger.ONE).toString(16)),
            WRONG_GROUP,
        )
    }

    @Test
    fun rejectsAModulusThatIsNotHex() {
        assertRejected(payload(modulus = "not-hex"), WRONG_GROUP)
        assertRejected(payload(modulus = ""), WRONG_GROUP)
    }

    @Test
    fun rejectsADifferentGenerator() {
        assertRejected(
            payload(generator = (SrpClient.GROUP.g.add(BigInteger.ONE)).toString(16)),
            WRONG_GROUP
        )
    }

    @Test
    fun rejectsADifferentHashAlgorithm() {
        assertRejected(payload(hashAlgorithm = "other${SrpClient.HASH_ALGORITHM}"), WRONG_GROUP)
    }

    @Test
    fun rejectsADifferentBitLength() {
        assertRejected(payload(bits = SrpClient.GROUP.n.bitLength() + 1), WRONG_GROUP)
    }

    @Test
    fun rejectsADifferentGroupHexLength() {
        assertRejected(payload(groupHexLength = SrpClient.GROUP_HEX_LENGTH + 1), WRONG_LENGTHS)
    }

    @Test
    fun rejectsADifferentSaltHexLength() {
        assertRejected(payload(saltHexLength = SrpClient.SALT_HEX_LENGTH + 1), WRONG_LENGTHS)
    }

    @Test
    fun rejectsADifferentEvidenceHexLength() {
        assertRejected(
            payload(evidenceHexLength = SrpClient.EVIDENCE_HEX_LENGTH + 1),
            WRONG_LENGTHS
        )
    }

    @Test
    fun rejectsASignedPayloadThatIsNotJson() {
        assertRejected("test=abc", INVALID_JSON)
    }

    @Test
    fun rejectsASignedPayloadWithAMissingField() {
        assertRejected(
            payload().replace(""""bits": ${SrpClient.GROUP.n.bitLength()},""", ""),
            INVALID_JSON
        )
    }

    private companion object {
        const val NOT_PINNED = "The message is not signed by the pinned key."
        const val WRONG_GROUP = "The server uses an SRP group this client does not accept."
        const val WRONG_LENGTHS =
            "The server validates SRP values in lengths this client does not accept."
        const val INVALID_JSON = "The signed modulus is not valid JSON."
    }
}
