package hu.urvdvy.android.secure_password_manager.core.crypto

import hu.urvdvy.android.secure_password_manager.testsupport.PgpTestSigner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.charset.StandardCharsets

class PgpVerifierTest {

    private val verifier = PgpVerifier()

    private fun assertRejected(message: String, expectedMessage: String) {
        val exception =
            assertThrows(PgpVerificationException::class.java) { verifier.verify(message) }
        assertEquals(expectedMessage, exception.message)
    }

    @Test
    fun rejectsAMessageSignedByAnUnpinnedKey() {
        assertRejected(PgpTestSigner.sign("""{"modulus":"ff"}"""), NOT_PINNED)
    }

    @Test
    fun rejectsAMessageSignedByAnUnpinnedKeyAsBytes() {
        val signed = PgpTestSigner.sign("payload").toByteArray(StandardCharsets.UTF_8)

        val exception =
            assertThrows(PgpVerificationException::class.java) { verifier.verify(signed) }
        assertEquals(NOT_PINNED, exception.message)
    }

    @Test
    fun rejectsAMessageWithoutASignature() {
        assertRejected(PgpTestSigner.sign("payload", includeSignature = false), NO_SIGNATURE)
    }

    @Test
    fun rejectsAnEmptyMessage() {
        assertRejected("", NO_DATA)
    }

    @Test
    fun rejectsAMalformedArmoredMessage() {
        assertThrows(PgpVerificationException::class.java) {
            verifier.verify("-----BEGIN PGP MESSAGE-----\n\n!!!!\n-----END PGP MESSAGE-----\n")
        }
    }

    private companion object {
        const val NOT_PINNED = "The message is not signed by the pinned key."
        const val NO_SIGNATURE = "The signed message carries no signature."
        const val NO_DATA = "The signed message carries no data."
    }
}
