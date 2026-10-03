package hu.urvdvy.android.secure_password_manager.core.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import java.nio.charset.StandardCharsets
import javax.inject.Inject
import javax.inject.Singleton

class DerivedKeys(
    val authSecret: ByteArray,
    val vaultKey: ByteArray,
) {
    fun wipe() {
        authSecret.fill(0)
        vaultKey.fill(0)
    }
}

@Singleton
class MasterKeyDerivation @Inject constructor() {

    fun derive(password: String, salt: ByteArray): DerivedKeys {
        val passwordBytes = password.toByteArray(StandardCharsets.UTF_8)
        val stretched = ByteArray(KEY_LENGTH_BYTES)
        try {
            Argon2BytesGenerator()
                .apply {
                    init(
                        Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                            .withSalt(salt)
                            .withMemoryAsKB(ARGON2_MEMORY_KIB)
                            .withIterations(ARGON2_ITERATIONS)
                            .withParallelism(ARGON2_PARALLELISM)
                            .build()
                    )
                    generateBytes(passwordBytes, stretched)
                }

            return DerivedKeys(
                authSecret = expand(stretched, INFO_AUTH),
                vaultKey = expand(stretched, INFO_VAULT),
            )
        } finally {
            passwordBytes.fill(0)
            stretched.fill(0)
        }
    }

    private fun expand(pseudoRandomKey: ByteArray, info: String): ByteArray {
        return ByteArray(KEY_LENGTH_BYTES).also { output ->
            HKDFBytesGenerator(SHA256Digest())
                .apply {
                    init(
                        HKDFParameters.skipExtractParameters(
                            pseudoRandomKey,
                            info.toByteArray(StandardCharsets.UTF_8)
                        )
                    )
                    generateBytes(
                        output,
                        0,
                        output.size
                    )
                }
        }
    }

    private companion object {
        const val ARGON2_MEMORY_KIB = 19 * 1024
        const val ARGON2_ITERATIONS = 2
        const val ARGON2_PARALLELISM = 1
        const val KEY_LENGTH_BYTES = 32
        const val INFO_AUTH = "v1/spm/srp-auth"
        const val INFO_VAULT = "v1/spm/vault-key"
    }
}
