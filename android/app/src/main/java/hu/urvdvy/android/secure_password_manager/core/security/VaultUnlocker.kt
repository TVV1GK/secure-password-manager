package hu.urvdvy.android.secure_password_manager.core.security

import hu.urvdvy.android.secure_password_manager.core.crypto.VaultCipher
import java.nio.charset.StandardCharsets
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class VaultUnlocker @Inject constructor(
    private val cipher: VaultCipher,
) {

    fun createKeyCheck(vaultKey: ByteArray): String =
        cipher.encrypt(vaultKey, KEY_CHECK_PLAINTEXT, KEY_CHECK_CONTEXT)

    private companion object {
        const val KEY_CHECK_CONTEXT = "spm/v1/key-check"
        val KEY_CHECK_PLAINTEXT: ByteArray = KEY_CHECK_CONTEXT.toByteArray(StandardCharsets.UTF_8)
    }
}
