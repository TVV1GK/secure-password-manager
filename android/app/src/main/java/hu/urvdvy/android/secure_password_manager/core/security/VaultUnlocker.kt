package hu.urvdvy.android.secure_password_manager.core.security

import hu.urvdvy.android.secure_password_manager.core.crypto.MasterKeyDerivation
import hu.urvdvy.android.secure_password_manager.core.crypto.VaultCipher
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.core.network.LocalFailure
import hu.urvdvy.android.secure_password_manager.core.storage.LocalAccountStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.bouncycastle.util.encoders.Hex
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class VaultUnlocker @Inject constructor(
    private val localAccountStore: LocalAccountStore,
    private val keyDerivation: MasterKeyDerivation,
    private val cipher: VaultCipher,
    private val keyHolder: VaultKeyHolder,
    private val biometricKeyManager: BiometricKeyManager,
) {

    fun createKeyCheck(vaultKey: ByteArray): String =
        cipher.encrypt(vaultKey, KEY_CHECK_PLAINTEXT, KEY_CHECK_CONTEXT)

    suspend fun unlockWithPassword(password: String) {
        val account = localAccountStore.readAccount()
            ?: throw AppException.Local(LocalFailure.NO_LOCAL_ACCOUNT)
        val keys = withContext(Dispatchers.Default) {
            keyDerivation.derive(password, Hex.decodeStrict(account.srpSaltHex))
        }
        try {
            if (!matchesKeyCheck(keys.vaultKey, account.keyCheck)) {
                throw AppException.Local(LocalFailure.WRONG_PASSWORD)
            }
            keyHolder.unlock(keys.vaultKey)
        } finally {
            keys.wipe()
        }
    }

    fun unlockWithBiometrics(authenticatedCipher: Cipher) {
        val account = localAccountStore.readAccount()
            ?: throw AppException.Local(LocalFailure.NO_LOCAL_ACCOUNT)
        val vaultKey = biometricKeyManager.unwrap(authenticatedCipher)
            ?: throw AppException.Local(LocalFailure.BIOMETRIC_UNAVAILABLE)
        try {
            if (!matchesKeyCheck(vaultKey, account.keyCheck)) {
                biometricKeyManager.disable()
                throw AppException.Local(LocalFailure.BIOMETRIC_UNAVAILABLE)
            }
            keyHolder.unlock(vaultKey)
        } finally {
            vaultKey.fill(0)
        }
    }

    private fun matchesKeyCheck(vaultKey: ByteArray, keyCheck: String): Boolean =
        cipher.decrypt(vaultKey, keyCheck, KEY_CHECK_CONTEXT)
            ?.let { plaintext -> MessageDigest.isEqual(plaintext, KEY_CHECK_PLAINTEXT) }
            ?: false

    private companion object {
        const val KEY_CHECK_CONTEXT = "spm/v1/key-check"
        val KEY_CHECK_PLAINTEXT: ByteArray = KEY_CHECK_CONTEXT.toByteArray(StandardCharsets.UTF_8)
    }
}
