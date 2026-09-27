package hu.urvdvy.android.secure_password_manager.core.storage

import kotlinx.serialization.Serializable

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
