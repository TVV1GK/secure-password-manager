package hu.urvdvy.android.secure_password_manager.api.vault

import kotlinx.serialization.Serializable
import java.time.Instant

@Serializable
data class VaultItemContent(
    val name: String,
    val username: String = "",
    val password: String = "",
    val urls: List<String> = emptyList(),
    val totp: String? = null,
)

data class VaultItem(
    val id: String,
    val content: VaultItemContent,
    val createdAt: Instant?,
    val updatedAt: Instant?,
    val pendingSync: Boolean,
)

sealed interface SyncStatus {
    data object Idle : SyncStatus
    data object Syncing : SyncStatus
    data object Offline : SyncStatus
    data class Failed(val message: String?) : SyncStatus
}
