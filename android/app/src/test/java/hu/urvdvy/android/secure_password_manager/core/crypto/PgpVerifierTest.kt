package hu.urvdvy.android.secure_password_manager.core.crypto

import hu.urvdvy.android.secure_password_manager.testsupport.PgpTestSigner
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.charset.StandardCharsets

class PgpVerifierTest {

    private val verifier = PgpVerifier(PgpTestSigner.certificate())

    private fun assertRejected(signedPayload: String, expectedMessage: String) {
        val exception =
            assertThrows(PgpVerificationException::class.java) { verifier.verify(signedPayload) }
        assertEquals(expectedMessage, exception.message)
    }

    @Test
    fun returnsTheDataOfAMessageSignedByThePinnedKey() {
        val data = verifier.verify(PgpTestSigner.sign(PAYLOAD))

        assertEquals(PAYLOAD, data.toString(StandardCharsets.UTF_8))
    }

    @Test
    fun returnsTheDataOfASignedMessageGivenAsBytes() {
        val signed = PgpTestSigner.sign(PAYLOAD).toByteArray(StandardCharsets.UTF_8)

        assertArrayEquals(
            PAYLOAD.toByteArray(StandardCharsets.UTF_8),
            verifier.verify(signed)
        )
    }

    @Test
    fun rejectsAMessageSignedByAnUnpinnedKey() {
        assertRejected(
            PgpTestSigner.sign(PAYLOAD, keyPair = PgpTestSigner.generateKeyPair()), NOT_PINNED
        )
    }

    @Test
    fun rejectsAMessageSignedByAnUnpinnedKeyAsBytes() {
        val signed = PgpTestSigner.sign(
            PAYLOAD,
            keyPair = PgpTestSigner.generateKeyPair()
        ).toByteArray(StandardCharsets.UTF_8)

        val exception =
            assertThrows(PgpVerificationException::class.java) { verifier.verify(signed) }
        assertEquals(NOT_PINNED, exception.message)
    }

    @Test
    fun rejectsDataThatDiffersFromWhatWasSigned() {
        val tampered = PgpTestSigner.sign(
            signedText = PAYLOAD,
            embeddedText = """{"wrong":xyz}"""
        )

        assertRejected(tampered, NOT_PINNED)
    }

    @Test
    fun rejectsAMessageWithoutASignature() {
        assertRejected(
            PgpTestSigner.sign(PAYLOAD, includeSignature = false),
            NO_SIGNATURE
        )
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

    @Test
    fun acceptsTheSignerAmongSeveralPinnedKeyRings() {
        val verifier =
            PgpVerifier(PgpTestSigner.unrelatedCertificate() + PgpTestSigner.certificate())

        val data = verifier.verify(PgpTestSigner.sign(PAYLOAD))

        assertEquals(PAYLOAD, data.toString(StandardCharsets.UTF_8))
    }

    private companion object {
        const val PAYLOAD = """{"test":"abc"}"""

        const val NOT_PINNED = "The message is not signed by the pinned key."
        const val NO_SIGNATURE = "The signed message carries no signature."
        const val NO_DATA = "The signed message carries no data."
    }
}
