package hu.urvdvy.android.secure_password_manager.core.crypto

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups
import org.bouncycastle.crypto.params.SRP6GroupParameters
import java.nio.charset.StandardCharsets
import javax.inject.Inject
import javax.inject.Singleton

class SignedModulusException(message: String, cause: Throwable? = null) : Exception(message, cause)

@Serializable
private data class ModulusPayload(
    val modulus: String,
    val generator: String,
    val hashAlgorithm: String,
    val bits: Int,
    val groupHexLength: Int,
    val saltHexLength: Int,
    val evidenceHexLength: Int,
)

@Singleton
class SignedModulusVerifier @Inject constructor(
    private val pgpVerifier: PgpVerifier,
    private val json: Json,
) {

    @Throws(SignedModulusException::class)
    fun verify(armoredMessage: String): SrpParameters =
        decode(verifySignature(armoredMessage)).let { payload ->
            verifyGroup(payload)
            verifyLengths(payload)

            SrpParameters(
                group = GROUP,
                hashAlgorithm = HASH_ALGORITHM,
                groupHexLength = payload.groupHexLength,
                saltHexLength = payload.saltHexLength,
                evidenceHexLength = payload.evidenceHexLength,
            )
        }


    private fun verifySignature(armoredMessage: String): ByteArray = runCatching {
        pgpVerifier.verify(armoredMessage)
    }.getOrElse { e ->
        throw SignedModulusException(e.message ?: "The signed modulus could not be verified.", e)
    }

    private fun decode(signedPayload: ByteArray): ModulusPayload = runCatching {
        json.decodeFromString<ModulusPayload>(signedPayload.toString(StandardCharsets.UTF_8))
    }.getOrElse { e -> throw SignedModulusException("The signed modulus is not valid JSON.", e) }

    private fun verifyGroup(payload: ModulusPayload) =
        runCatching {
            payload.bits == GROUP.n.bitLength() &&
                    payload.hashAlgorithm.equals(HASH_ALGORITHM, ignoreCase = true) &&
                    HexUtil.toBigInteger(payload.modulus) == GROUP.n &&
                    HexUtil.toBigInteger(payload.generator) == GROUP.g
        }
            .getOrElse { false }
            .takeUnless { matches -> matches }
            ?.also {
                throw SignedModulusException("The server uses an SRP group this client does not accept.")
            }

    private fun verifyLengths(payload: ModulusPayload) {
        if (payload.groupHexLength != GROUP_HEX_LENGTH ||
            payload.saltHexLength != SALT_HEX_LENGTH ||
            payload.evidenceHexLength != EVIDENCE_HEX_LENGTH
        ) {
            throw SignedModulusException("The server validates SRP values in lengths this client does not accept.")
        }
    }

    companion object {
        val GROUP: SRP6GroupParameters = SRP6StandardGroups.rfc5054_2048
        const val HASH_ALGORITHM = "SHA-256"
        const val GROUP_HEX_LENGTH = 512
        const val SALT_HEX_LENGTH = 64
        const val EVIDENCE_HEX_LENGTH = 64
    }
}
