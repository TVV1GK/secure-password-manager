package hu.urvdvy.android.secure_password_manager.core.storage

import android.content.Context
import androidx.core.content.edit
import dagger.hilt.android.qualifiers.ApplicationContext
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import kotlinx.serialization.Serializable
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
        decode(KEY_COOKIES, payload)
    } ?: emptyList()

    fun writeCookies(cookieList: List<StoredCookie>) =
        cookieList
            .takeIf(List<StoredCookie>::isNotEmpty)
            ?.let { cookies ->
                write(
                    KEY_COOKIES,
                    json.encodeToString(cookies)
                )
            } ?: preferences.edit { remove(KEY_COOKIES) }

    fun readAccountEmail(): String? = read(KEY_EMAIL)?.ifBlank { null }

    fun writeAccountEmail(email: String) = write(KEY_EMAIL, email)

    fun readSecondFactorChallenge(): SecondFactorChallenge? =
        read(KEY_SECOND_FACTOR)?.let { payload ->
            decode(KEY_SECOND_FACTOR, payload)
        }

    fun writeSecondFactorChallenge(challenge: SecondFactorChallenge?) = challenge?.let { value ->
        write(KEY_SECOND_FACTOR, json.encodeToString(value))
    } ?: preferences.edit { remove(KEY_SECOND_FACTOR) }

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
        const val PREFERENCES_NAME = "spm_session"
        const val KEYSTORE_KEY_ALIAS = "spm.session"
        const val KEY_COOKIES = "session.cookies"
        const val KEY_EMAIL = "session.accountEmail"
        const val KEY_SECOND_FACTOR = "session.secondFactor"
    }
}
