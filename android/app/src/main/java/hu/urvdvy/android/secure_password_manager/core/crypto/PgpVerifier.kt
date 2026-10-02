package hu.urvdvy.android.secure_password_manager.core.crypto

import hu.urvdvy.android.secure_password_manager.BuildConfig
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyRingCollection
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureList
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.bc.BcPGPObjectFactory
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentVerifierBuilderProvider
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.util.Base64
import javax.inject.Inject
import javax.inject.Singleton

class PgpVerificationException(message: String, cause: Throwable? = null) :
    Exception(message, cause)

@Singleton
class PgpVerifier @Inject constructor() {

    private val pinnedCertificate: ByteArray = Base64.getDecoder()
        .decode(BuildConfig.PGP_PUBLIC_KEY_BASE64)

    @Throws(PgpVerificationException::class)
    fun verify(armoredMessage: String): ByteArray =
        verify(armoredMessage.toByteArray(StandardCharsets.UTF_8))

    @Throws(PgpVerificationException::class)
    fun verify(signedMessage: ByteArray): ByteArray = parse(signedMessage).takeIf { message ->
        pinnedKeys().any { key -> verifiesWith(message.signature, key, message.data) }
    }
        ?.data
        ?: throw PgpVerificationException("The message is not signed by the pinned key.")

    private fun pinnedKeys(): List<PGPPublicKey> = runCatching {
        PGPPublicKeyRingCollection(
            PGPUtil.getDecoderStream(ByteArrayInputStream(pinnedCertificate)),
            BcKeyFingerprintCalculator(),
        ).keyRings.asSequence().flatMap { ring -> ring.publicKeys.asSequence() }.toList()
    }.getOrElse { e ->
        throw PgpVerificationException("The pinned signing certificate cannot be read.", e)
    }

    private fun verifiesWith(signature: PGPSignature, key: PGPPublicKey, data: ByteArray): Boolean =
        signature.runCatching {
            init(BcPGPContentVerifierBuilderProvider(), key)
            update(data)
            verify()
        }.getOrElse { false }

    private fun parse(signedMessage: ByteArray): SignedMessage {
        var data: ByteArray? = null
        var signature: PGPSignature? = null
        BcPGPObjectFactory(
            PGPUtil.getDecoderStream(ByteArrayInputStream(signedMessage))
        ).runCatching {
            while (true) {
                when (val next = nextObject() ?: break) {
                    is PGPLiteralData -> data = next.inputStream.readBytes()
                    is PGPSignatureList -> signature = next.firstOrNull()
                }
            }
        }.getOrElse { e ->
            throw PgpVerificationException("The signed message cannot be parsed.", e)
        }

        return SignedMessage(
            data = data
                ?: throw PgpVerificationException("The signed message carries no data."),
            signature = signature
                ?: throw PgpVerificationException("The signed message carries no signature."),
        )
    }

    private class SignedMessage(val data: ByteArray, val signature: PGPSignature)
}
