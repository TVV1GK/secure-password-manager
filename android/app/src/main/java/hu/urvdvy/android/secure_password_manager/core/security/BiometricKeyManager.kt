package hu.urvdvy.android.secure_password_manager.core.security

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import dagger.hilt.android.qualifiers.ApplicationContext
import hu.urvdvy.android.secure_password_manager.core.storage.BiometricWrappedKey
import hu.urvdvy.android.secure_password_manager.core.storage.KeyStoreCipher
import hu.urvdvy.android.secure_password_manager.core.storage.KeyStoreCipher.Companion.ANDROID_KEYSTORE
import hu.urvdvy.android.secure_password_manager.core.storage.KeyStoreCipher.Companion.KEY_SIZE_BITS
import hu.urvdvy.android.secure_password_manager.core.storage.KeyStoreCipher.Companion.TAG_LENGTH_BITS
import hu.urvdvy.android.secure_password_manager.core.storage.KeyStoreCipher.Companion.TRANSFORMATION
import hu.urvdvy.android.secure_password_manager.core.storage.LocalAccountStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class BiometricKeyManager @Inject constructor(
    @ApplicationContext private val context: Context,
    private val localAccountStore: LocalAccountStore,
    private val keyStoreCipher: KeyStoreCipher,
) {

    private val _isEnabled = MutableStateFlow(localAccountStore.readBiometricKey() != null)
    val isEnabled: StateFlow<Boolean> = _isEnabled.asStateFlow()

    fun isAvailable(): Boolean =
        BiometricManager.from(context)
            .canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    fun createEnrollmentCipher(): Cipher? = runCatching {
        keyStoreCipher.deleteSecretKey(KEYSTORE_KEY_ALIAS)
        Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, generateKey()) }
    }.getOrNull()

    fun completeEnrollment(authenticatedCipher: Cipher, vaultKey: ByteArray): Boolean =
        runCatching {
            authenticatedCipher.doFinal(vaultKey).let { ciphertext ->
                localAccountStore.writeBiometricKey(
                    BiometricWrappedKey(
                        iv = authenticatedCipher.iv,
                        ciphertext = ciphertext,
                    )
                )
            }
            _isEnabled.value = true
            true
        }.getOrElse { false }

    fun createUnlockCipher(): Cipher? {
        val wrapped = localAccountStore.readBiometricKey() ?: return null.also { disable() }
        return runCatching {
            val key = keyStoreCipher.loadSecretKey(KEYSTORE_KEY_ALIAS)
                ?: return null.also { disable() }
            Cipher.getInstance(TRANSFORMATION).apply {
                init(
                    Cipher.DECRYPT_MODE,
                    key,
                    GCMParameterSpec(TAG_LENGTH_BITS, wrapped.iv)
                )
            }
        }.getOrElse {
            disable()
            null
        }
    }

    fun unwrap(authenticatedCipher: Cipher): ByteArray? =
        localAccountStore.readBiometricKey()?.let { wrapped ->
            runCatching {
                authenticatedCipher.doFinal(wrapped.ciphertext)
            }.getOrNull()
        }

    fun disable() {
        localAccountStore.writeBiometricKey(null)
        keyStoreCipher.deleteSecretKey(KEYSTORE_KEY_ALIAS)
        _isEnabled.value = false
    }

    private fun generateKey(): SecretKey =
        KeyGenerator
            .getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            .apply {
                init(
                    KeyGenParameterSpec.Builder(
                        KEYSTORE_KEY_ALIAS,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(KEY_SIZE_BITS)
                        .setUserAuthenticationRequired(true)
                        .setInvalidatedByBiometricEnrollment(true)
                        .apply {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                setUserAuthenticationParameters(
                                    0,
                                    KeyProperties.AUTH_BIOMETRIC_STRONG
                                )
                            } else {
                                @Suppress("Deprecation")
                                setUserAuthenticationValidityDurationSeconds(-1)
                            }
                        }
                        .build())
            }
            .generateKey()

    private companion object {
        const val KEYSTORE_KEY_ALIAS = "spm.biometric"
    }
}
