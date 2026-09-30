package hu.urvdvy.android.secure_password_manager.core.storage

import android.content.Context
import androidx.core.content.edit
import dagger.hilt.android.qualifiers.ApplicationContext
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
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
class EncryptedSessionStore @Inject constructor(
    @ApplicationContext context: Context,
    private val cipher: KeyStoreCipher,
    private val json: Json,
) {

    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    fun readCookies(): List<StoredCookie> {
        val encoded = preferences.getString(KEY_COOKIES, null) ?: return emptyList()
        val payload = cipher.decrypt(KEYSTORE_KEY_ALIAS, encoded)
        if (payload == null) {
            remove(KEY_COOKIES)
            return emptyList()
        }

        return try {
            json.decodeFromString(
                ListSerializer(StoredCookie.serializer()),
                payload.toString(StandardCharsets.UTF_8),
            )
        } catch (_: IllegalArgumentException) {
            remove(KEY_COOKIES)
            emptyList()
        }
    }

    fun writeCookies(cookies: List<StoredCookie>) {
        if (cookies.isEmpty()) {
            remove(KEY_COOKIES)
            return
        }

        val plaintext = json
            .encodeToString(ListSerializer(StoredCookie.serializer()), cookies)
            .toByteArray(StandardCharsets.UTF_8)
        val encoded = cipher.encrypt(KEYSTORE_KEY_ALIAS, plaintext)
        plaintext.fill(0)

        if (encoded == null) {
            remove(KEY_COOKIES)
        } else {
            edit(KEY_COOKIES, encoded)
        }
    }

    fun readAccountEmail(): String? {
        val encoded = preferences.getString(KEY_EMAIL, null) ?: return null
        val payload = cipher.decrypt(KEYSTORE_KEY_ALIAS, encoded)
        if (payload == null) {
            remove(KEY_EMAIL)
            return null
        }
        return payload.toString(StandardCharsets.UTF_8).ifBlank { null }
    }

    fun writeAccountEmail(email: String) {
        val encoded = cipher.encrypt(KEYSTORE_KEY_ALIAS, email.toByteArray(StandardCharsets.UTF_8))
        if (encoded == null) {
            remove(KEY_EMAIL)
        } else {
            edit(KEY_EMAIL, encoded)
        }
    }

    fun readSecondFactorChallenge(): SecondFactorChallenge? {
        val encoded = preferences.getString(KEY_SECOND_FACTOR, null) ?: return null
        val payload = cipher.decrypt(KEYSTORE_KEY_ALIAS, encoded)
        if (payload == null) {
            remove(KEY_SECOND_FACTOR)
            return null
        }

        return try {
            json.decodeFromString(
                SecondFactorChallenge.serializer(),
                payload.toString(StandardCharsets.UTF_8),
            )
        } catch (_: IllegalArgumentException) {
            remove(KEY_SECOND_FACTOR)
            null
        }
    }

    fun writeSecondFactorChallenge(challenge: SecondFactorChallenge?) {
        if (challenge == null) {
            remove(KEY_SECOND_FACTOR)
            return
        }

        val plaintext = json
            .encodeToString(SecondFactorChallenge.serializer(), challenge)
            .toByteArray(StandardCharsets.UTF_8)
        val encoded = cipher.encrypt(KEYSTORE_KEY_ALIAS, plaintext)
        plaintext.fill(0)

        if (encoded == null) {
            remove(KEY_SECOND_FACTOR)
        } else {
            edit(KEY_SECOND_FACTOR, encoded)
        }
    }

    fun clear() {
        preferences.edit { clear() }
    }

    private fun remove(key: String) {
        preferences.edit { remove(key) }
    }

    private fun edit(key: String, encoded: String) {
        preferences.edit { putString(key, encoded) }
    }

    private companion object {
        const val PREFERENCES_NAME = "spm_session"
        const val KEYSTORE_KEY_ALIAS = "spm.session"
        const val KEY_COOKIES = "session.cookies"
        const val KEY_EMAIL = "session.accountEmail"
        const val KEY_SECOND_FACTOR = "session.secondFactor"
    }
}
