package hu.urvdvy.android.secure_password_manager.core.storage

import android.content.Context
import androidx.core.content.edit
import dagger.hilt.android.qualifiers.ApplicationContext
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import kotlinx.serialization.DeserializationStrategy
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import javax.inject.Inject
import javax.inject.Singleton

@Serializable
data class StoredCookie(
    val name: String,
    val value: String,
    val domain: String,
    val path: String,
    val hostOnly: Boolean,
    val secure: Boolean,
    val httpOnly: Boolean,
    val expiresAtEpochMillis: Long,
)

@Singleton
class SessionStore @Inject constructor(
    @ApplicationContext context: Context,
    private val cipher: KeyStoreCipher,
    private val json: Json,
) {

    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    fun readCookies(): List<StoredCookie> = read(KEY_COOKIES)?.let { payload ->
        decode(KEY_COOKIES, ListSerializer(StoredCookie.serializer()), payload)
    } ?: emptyList()

    fun writeCookies(cookies: List<StoredCookie>) {
        if (cookies.isEmpty()) {
            preferences.edit { remove(KEY_COOKIES) }
        } else {
            write(
                KEY_COOKIES,
                json.encodeToString(ListSerializer(StoredCookie.serializer()), cookies)
            )
        }
    }

    fun readAccountEmail(): String? = read(KEY_EMAIL)?.ifBlank { null }

    fun writeAccountEmail(email: String) {
        write(KEY_EMAIL, email)
    }

    fun readSecondFactorChallenge(): SecondFactorChallenge? =
        read(KEY_SECOND_FACTOR)?.let { payload ->
            decode(KEY_SECOND_FACTOR, SecondFactorChallenge.serializer(), payload)
        }

    fun writeSecondFactorChallenge(challenge: SecondFactorChallenge?) {
        if (challenge == null) {
            preferences.edit { remove(KEY_SECOND_FACTOR) }
        } else {
            write(
                KEY_SECOND_FACTOR,
                json.encodeToString(SecondFactorChallenge.serializer(), challenge)
            )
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
        const val PREFERENCES_NAME = "spm_session"
        const val KEYSTORE_KEY_ALIAS = "spm.session"
        const val KEY_COOKIES = "session.cookies"
        const val KEY_EMAIL = "session.accountEmail"
        const val KEY_SECOND_FACTOR = "session.secondFactor"
    }
}
