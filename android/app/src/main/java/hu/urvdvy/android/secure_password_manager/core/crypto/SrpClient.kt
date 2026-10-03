package hu.urvdvy.android.secure_password_manager.core.crypto

import org.bouncycastle.crypto.CryptoException
import org.bouncycastle.crypto.Digest
import org.bouncycastle.crypto.agreement.srp.SRP6Client
import org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups
import org.bouncycastle.crypto.agreement.srp.SRP6VerifierGenerator
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.SRP6GroupParameters
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SrpClient @Inject constructor(
    private val secureRandom: SecureRandom,
) {

    fun createVerifier(identity: String, salt: ByteArray, authSecret: ByteArray): String =
        SRP6VerifierGenerator().run {
            require(salt.size == SALT_BYTES) { "Salt must be $SALT_BYTES bytes." }
            init(GROUP, newDigest())
            generateVerifier(
                salt,
                identity.toByteArray(StandardCharsets.UTF_8),
                authSecret
            )
        }.let { verifier -> HexUtil.toHex(verifier, GROUP_HEX_LENGTH) }

    @Throws(CryptoException::class)
    fun respond(
        identity: String,
        salt: ByteArray,
        authSecret: ByteArray,
        serverPublicValueHex: String,
    ): SrpProof = SRP6Client().run {
        init(GROUP, newDigest(), secureRandom)

        val clientPublicValue = generateClientCredentials(
            salt,
            identity.toByteArray(StandardCharsets.UTF_8),
            authSecret,
        )
        calculateSecret(parseHex(serverPublicValueHex))
        val clientEvidence = calculateClientEvidenceMessage()

        SrpProof(
            clientPublicValueHex = HexUtil.toHex(clientPublicValue, GROUP_HEX_LENGTH),
            clientEvidenceMessageHex = HexUtil.toHex(clientEvidence, EVIDENCE_HEX_LENGTH),
            serverEvidenceVerifier = { serverEvidenceHex ->
                runCatching {
                    verifyServerEvidenceMessage(parseHex(serverEvidenceHex))
                }.getOrElse { false }
            },
        )
    }


    private fun parseHex(hex: String): BigInteger = try {
        HexUtil.toBigInteger(hex)
    } catch (e: IllegalArgumentException) {
        throw CryptoException("The server sent a malformed SRP value.", e)
    }

    companion object {
        val GROUP: SRP6GroupParameters = SRP6StandardGroups.rfc5054_2048
        const val HASH_ALGORITHM = "SHA-256"
        const val GROUP_HEX_LENGTH = 512
        const val SALT_HEX_LENGTH = 64
        const val SALT_BYTES = SALT_HEX_LENGTH / 2
        const val EVIDENCE_HEX_LENGTH = 64

        private fun newDigest(): Digest = SHA256Digest()
    }
}

class SrpProof(
    val clientPublicValueHex: String,
    val clientEvidenceMessageHex: String,
    private val serverEvidenceVerifier: (String) -> Boolean,
) {
    fun verifyServer(serverEvidenceMessageHex: String?): Boolean =
        !serverEvidenceMessageHex.isNullOrBlank() && serverEvidenceVerifier(serverEvidenceMessageHex)
}
