package hu.urvdvy.android.secure_password_manager.core.crypto

import hu.urvdvy.android.secure_password_manager.testsupport.PgpTestSigner
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SignedModulusVerifierTest {

    private val verifier = SignedModulusVerifier(PgpVerifier(), Json { ignoreUnknownKeys = true })

    private val validPayload = """
        {
          "modulus": "${HexUtil.toHex(SrpClient.GROUP.n, SrpClient.GROUP_HEX_LENGTH)}",
          "generator": "${SrpClient.GROUP.g.toString(16)}",
          "hashAlgorithm": "${SrpClient.HASH_ALGORITHM}",
          "bits": ${SrpClient.GROUP.n.bitLength()},
          "groupHexLength": ${SrpClient.GROUP_HEX_LENGTH},
          "saltHexLength": ${SrpClient.SALT_HEX_LENGTH},
          "evidenceHexLength": ${SrpClient.EVIDENCE_HEX_LENGTH}
        }
    """.trimIndent()

    @Test
    fun rejectsTheExpectedGroupWhenItIsNotSignedByThePinnedKey() {
        val exception = assertThrows(SignedModulusException::class.java) {
            verifier.verify(PgpTestSigner.sign(validPayload))
        }

        assertEquals("The message is not signed by the pinned key.", exception.message)
        assertTrue(exception.cause is PgpVerificationException)
    }

    @Test
    fun rejectsAnUnsignedPayload() {
        val exception = assertThrows(SignedModulusException::class.java) {
            verifier.verify(PgpTestSigner.sign(validPayload, includeSignature = false))
        }

        assertTrue(exception.cause is PgpVerificationException)
    }

    @Test
    fun rejectsPlainJson() {
        assertThrows(SignedModulusException::class.java) { verifier.verify(validPayload) }
    }
}
