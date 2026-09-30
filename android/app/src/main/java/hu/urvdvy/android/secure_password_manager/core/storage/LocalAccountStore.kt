package hu.urvdvy.android.secure_password_manager.core.storage

import android.content.Context
import androidx.core.content.edit
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.serialization.DeserializationStrategy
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
    val iv: String,
    val ciphertext: String,
)

@Singleton
class LocalAccountStore @Inject constructor(
    @ApplicationContext context: Context,
    private val cipher: KeyStoreCipher,
    private val json: Json,
) {

    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    fun readAccount(): LocalAccount? = read(KEY_ACCOUNT)?.let { payload ->
        decode(KEY_ACCOUNT, LocalAccount.serializer(), payload)
    }

    fun writeAccount(account: LocalAccount) =
        write(KEY_ACCOUNT, json.encodeToString(LocalAccount.serializer(), account))

    fun readBiometricKey(): BiometricWrappedKey? = read(KEY_BIOMETRIC)?.let { payload ->
        decode(KEY_BIOMETRIC, BiometricWrappedKey.serializer(), payload)
    }

    fun writeBiometricKey(key: BiometricWrappedKey?) {
        if (key == null) {
            preferences.edit { remove(KEY_BIOMETRIC) }
        } else {
            write(KEY_BIOMETRIC, json.encodeToString(BiometricWrappedKey.serializer(), key))
        }
    }

    fun clear() {
        preferences.edit { clear() }
    }

    private fun read(key: String): String? {
        val encoded = preferences.getString(key, null) ?: return null
        val payload = cipher.decrypt(KEYSTORE_KEY_ALIAS, encoded)
        if (payload == null) {
            preferences.edit { remove(key) }
            return null
        }
        return payload.toString(StandardCharsets.UTF_8)
    }

    private fun write(key: String, value: String) {
        val plaintext = value.toByteArray(StandardCharsets.UTF_8)
        val encoded = cipher.encrypt(KEYSTORE_KEY_ALIAS, plaintext)
        plaintext.fill(0)
        preferences.edit {
            if (encoded == null) remove(key) else putString(key, encoded)
        }
    }

    private fun <T> decode(
        key: String,
        deserializer: DeserializationStrategy<T>,
        payload: String
    ): T? = try {
        return json.decodeFromString(deserializer, payload)
    } catch (_: IllegalArgumentException) {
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
