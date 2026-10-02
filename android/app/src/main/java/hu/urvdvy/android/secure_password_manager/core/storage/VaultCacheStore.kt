package hu.urvdvy.android.secure_password_manager.core.storage

import android.content.Context
import android.util.AtomicFile
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import javax.inject.Inject
import javax.inject.Singleton

@Serializable
data class CachedVaultItem(
    val id: String,
    val data: String,
    val createdAt: String? = null,
    val updatedAt: String? = null,
)

@Serializable
enum class PendingOperationType {
    CREATE,
    REPLACE,
    DELETE,
}

@Serializable
data class PendingOperation(
    val itemId: String,
    val type: PendingOperationType,
    val data: String? = null,
    val queuedAtEpochMillis: Long,
)

@Serializable
data class VaultCache(
    val email: String,
    val latestEventId: String? = null,
    val items: List<CachedVaultItem> = emptyList(),
    val pending: List<PendingOperation> = emptyList(),
)

@Singleton
class VaultCacheStore @Inject constructor(
    @ApplicationContext context: Context,
    private val cipher: KeyStoreCipher,
    private val json: Json,
) {

    private val file = AtomicFile(File(context.noBackupFilesDir, FILE_NAME))

    @Synchronized
    fun read(): VaultCache? {
        val encoded = runCatching {
            file.readFully().toString(StandardCharsets.UTF_8)
        }.getOrNull() ?: return null

        val payload = cipher.decrypt(KEYSTORE_KEY_ALIAS, encoded)
            ?: return null.also { file.delete() }

        try {
            return runCatching {
                json.decodeFromString<VaultCache>(payload.toString(StandardCharsets.UTF_8))
            }.getOrElse {
                file.delete()
                null
            }
        } finally {
            payload.fill(0)
        }
    }

    @Synchronized
    fun write(cache: VaultCache) {
        val plaintext = json
            .encodeToString<VaultCache>(cache)
            .toByteArray(StandardCharsets.UTF_8)

        val encoded = try {
            cipher.encrypt(KEYSTORE_KEY_ALIAS, plaintext)
                ?: throw IOException("The vault cache could not be encrypted.")
        } finally {
            plaintext.fill(0)
        }

        val stream = file.startWrite()
        try {
            stream.write(encoded.toByteArray(StandardCharsets.UTF_8))
            file.finishWrite(stream)
        } catch (e: IOException) {
            file.failWrite(stream)
            throw e
        }
    }

    @Synchronized
    fun clear() {
        file.delete()
        cipher.deleteSecretKey(KEYSTORE_KEY_ALIAS)
    }

    private companion object {
        const val FILE_NAME = "spm_vault.cache"
        const val KEYSTORE_KEY_ALIAS = "spm.vault"
    }
}
