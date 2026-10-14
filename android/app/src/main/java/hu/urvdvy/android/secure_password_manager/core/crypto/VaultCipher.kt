package hu.urvdvy.android.secure_password_manager.core.crypto

import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.GCMBlockCipher
import org.bouncycastle.crypto.modes.GCMModeCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class VaultCipher @Inject constructor(
    private val secureRandom: SecureRandom,
) {

    fun encrypt(key: ByteArray, plaintext: ByteArray, associatedData: String): String {
        val nonce = ByteArray(NONCE_LENGTH_BYTES).also(secureRandom::nextBytes)
        val cipher = newCipher(forEncryption = true, key, nonce, associatedData)
        val output = ByteArray(NONCE_LENGTH_BYTES + cipher.getOutputSize(plaintext.size))
        nonce.copyInto(output)
        val written = cipher.processBytes(plaintext, 0, plaintext.size, output, NONCE_LENGTH_BYTES)
        cipher.doFinal(output, NONCE_LENGTH_BYTES + written)

        return Base64.getEncoder().encodeToString(output)
    }

    fun decrypt(key: ByteArray, envelope: String, associatedData: String): ByteArray? {
        val payload = runCatching { Base64.getDecoder().decode(envelope) }
            .getOrNull()
            ?.takeIf { decoded -> decoded.size >= NONCE_LENGTH_BYTES + TAG_LENGTH_BITS / 8 }
            ?: return null
        val nonce = payload.copyOfRange(0, NONCE_LENGTH_BYTES)
        val ciphertextLength = payload.size - NONCE_LENGTH_BYTES
        val cipher = newCipher(forEncryption = false, key, nonce, associatedData)
        val output = ByteArray(cipher.getOutputSize(ciphertextLength))

        return runCatching {
            try {
                cipher.processBytes(payload, NONCE_LENGTH_BYTES, ciphertextLength, output, 0)
                    .let { written -> output.copyOf(written + cipher.doFinal(output, written)) }
            } finally {
                output.fill(0)
            }
        }.getOrNull()
    }

    private fun newCipher(
        forEncryption: Boolean,
        key: ByteArray,
        nonce: ByteArray,
        associatedData: String,
    ): GCMModeCipher = GCMBlockCipher.newInstance(AESEngine.newInstance()).apply {
        init(
            forEncryption,
            AEADParameters(
                KeyParameter(key),
                TAG_LENGTH_BITS,
                nonce,
                associatedData.toByteArray(StandardCharsets.UTF_8),
            ),
        )
    }

    private companion object {
        const val NONCE_LENGTH_BYTES = 12
        const val TAG_LENGTH_BITS = 128
    }
}
