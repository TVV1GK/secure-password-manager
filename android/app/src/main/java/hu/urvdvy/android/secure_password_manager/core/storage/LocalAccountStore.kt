package hu.urvdvy.android.secure_password_manager.core.storage

import android.content.Context
import androidx.core.content.edit
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import javax.inject.Inject
import javax.inject.Singleton

@Serializable
data class LocalAccount(
    val email: String,
    val srpSaltHex: String,
    val keyCheck: String,
)

@Serializable
data class BiometricWrappedKey(
    val iv: ByteArray,
    val ciphertext: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as BiometricWrappedKey

        if (!iv.contentEquals(other.iv)) return false
        if (!ciphertext.contentEquals(other.ciphertext)) return false

        return true
    }

    override fun hashCode(): Int {
        var result = iv.contentHashCode()
        result = 31 * result + ciphertext.contentHashCode()
        return result
    }
}

@Singleton
class LocalAccountStore @Inject constructor(
    @ApplicationContext context: Context,
    private val cipher: KeyStoreCipher,
    private val json: Json,
) {

    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    fun readAccount(): LocalAccount? = read(KEY_ACCOUNT)?.let { payload ->
        decode(KEY_ACCOUNT, payload)
    }

    fun writeAccount(account: LocalAccount) =
        write(KEY_ACCOUNT, json.encodeToString(account))

    fun readBiometricKey(): BiometricWrappedKey? = read(KEY_BIOMETRIC)?.let { payload ->
        decode(KEY_BIOMETRIC, payload)
    }

    fun writeBiometricKey(key: BiometricWrappedKey?) = key?.let { value ->
        write(KEY_BIOMETRIC, json.encodeToString(value))
    } ?: preferences.edit { remove(KEY_BIOMETRIC) }

    fun clear() {
        preferences.edit { clear() }
        cipher.deleteSecretKey(KEYSTORE_KEY_ALIAS)
    }

    private fun read(key: String): String? {
        val encoded = preferences.getString(key, null) ?: return null

        return cipher.decrypt(KEYSTORE_KEY_ALIAS, encoded)
            ?.let { payload ->
                payload
                    .toString(StandardCharsets.UTF_8)
                    .also { payload.fill(0) }
            }
            ?: null.also {
                preferences.edit { remove(key) }
            }
    }

    private fun write(key: String, value: String) {
        val plaintext = value.toByteArray(StandardCharsets.UTF_8)

        val encoded = try {
            cipher.encrypt(KEYSTORE_KEY_ALIAS, plaintext)
        } finally {
            plaintext.fill(0)
        }

        preferences.edit {
            if (encoded == null) remove(key) else putString(key, encoded)
        }
    }

    private inline fun <reified T> decode(key: String, payload: String): T? = runCatching {
        json.decodeFromString<T>(payload)
    }.getOrElse {
        preferences.edit { remove(key) }
        null
    }

    private companion object {
        const val PREFERENCES_NAME = "spm_account"
        const val KEYSTORE_KEY_ALIAS = "spm.account"
        const val KEY_ACCOUNT = "account.local"
        const val KEY_BIOMETRIC = "account.biometricKey"
    }
}
