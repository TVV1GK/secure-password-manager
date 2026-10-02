package hu.urvdvy.android.secure_password_manager.core.storage

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class KeyStoreCipher @Inject constructor(
    private val secureRandom: SecureRandom,
) {

    fun encrypt(keyAlias: String, plaintext: ByteArray): String? = runCatching {
        Cipher.getInstance(TRANSFORMATION).apply {
            init(
                Cipher.ENCRYPT_MODE,
                secretKey(keyAlias),
                GCMParameterSpec(
                    TAG_LENGTH_BITS,
                    ByteArray(IV_LENGTH_BYTES).also(secureRandom::nextBytes)
                )
            )
        }
            .let { cipher -> cipher.iv + cipher.doFinal(plaintext) }
            .let { input -> Base64.encodeToString(input, Base64.NO_WRAP) }
    }.getOrNull()

    fun decrypt(keyAlias: String, encoded: String?): ByteArray? =
        encoded
            ?.takeIf(String::isNotEmpty)
            ?.let { value ->
                runCatching {
                    Base64.decode(value, Base64.NO_WRAP)
                }.getOrNull()
            }
            ?.takeIf { raw -> raw.size > IV_LENGTH_BYTES }
            ?.let { raw ->
                runCatching {
                    Cipher.getInstance(TRANSFORMATION).apply {
                        init(
                            Cipher.DECRYPT_MODE,
                            secretKey(keyAlias),
                            GCMParameterSpec(
                                TAG_LENGTH_BITS,
                                raw,
                                0,
                                IV_LENGTH_BYTES,
                            ),
                        )
                    }.doFinal(
                        raw,
                        IV_LENGTH_BYTES,
                        raw.size - IV_LENGTH_BYTES,
                    )
                }.getOrNull()
            }

    fun loadSecretKey(keyAlias: String): SecretKey? =
        getKeyStore()
            .getEntry(keyAlias, null)
            ?.let { entry -> entry as? KeyStore.SecretKeyEntry }
            ?.secretKey

    fun deleteSecretKey(keyAlias: String): Boolean = runCatching {
        getKeyStore().deleteEntry(keyAlias)
        true
    }.getOrElse { false }

    private fun getKeyStore(): KeyStore =
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    private fun secretKey(keyAlias: String): SecretKey = loadSecretKey(keyAlias)
        ?: KeyGenerator
            .getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            .apply {
                init(
                    KeyGenParameterSpec.Builder(
                        keyAlias,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    )
                        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setKeySize(KEY_SIZE_BITS)
                        .build(),
                )
            }
            .generateKey()

    companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val KEY_SIZE_BITS = 256
        const val IV_LENGTH_BYTES = 12
        const val TAG_LENGTH_BITS = 128
    }
}
