package hu.urvdvy.android.secure_password_manager.api.vault

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.crypto.VaultCipher
import hu.urvdvy.android.secure_password_manager.core.network.ApiCall
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.core.network.ConnectivityObserver
import hu.urvdvy.android.secure_password_manager.core.network.LocalFailure
import hu.urvdvy.android.secure_password_manager.core.security.VaultKeyHolder
import hu.urvdvy.android.secure_password_manager.core.session.SessionManager
import hu.urvdvy.android.secure_password_manager.core.session.SessionState
import hu.urvdvy.android.secure_password_manager.core.storage.CachedVaultItem
import hu.urvdvy.android.secure_password_manager.core.storage.LocalAccountStore
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperation
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperationType
import hu.urvdvy.android.secure_password_manager.core.storage.VaultCache
import hu.urvdvy.android.secure_password_manager.core.storage.VaultCacheStore
import hu.urvdvy.android.secure_password_manager.di.ApplicationScope
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class VaultRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val api: VaultApi,
    private val apiCall: ApiCall,
    private val cacheStore: VaultCacheStore,
    private val localAccountStore: LocalAccountStore,
    private val keyHolder: VaultKeyHolder,
    private val sessionManager: SessionManager,
    private val cipher: VaultCipher,
    private val json: Json,
    connectivity: ConnectivityObserver,
    @param:ApplicationScope private val scope: CoroutineScope,
) {

    private val cacheLock = Mutex()
    private val syncLock = Mutex()

    private val _items = MutableStateFlow<List<VaultItem>>(emptyList())
    val items: StateFlow<List<VaultItem>> = _items.asStateFlow()

    private val _syncStatus = MutableStateFlow<SyncStatus>(SyncStatus.Idle)
    val syncStatus: StateFlow<SyncStatus> = _syncStatus.asStateFlow()

    private var decrypted: Map<String, Pair<String, VaultItemContent?>> = emptyMap()

    init {
        scope.launch {
            combine(
                keyHolder.isUnlocked,
                connectivity.isOnline
            ) { unlocked, online -> unlocked to online }
                .collect { (unlocked, online) ->
                    if (unlocked) {
                        refreshView()
                        if (online) requestSync()
                    } else {
                        cacheLock.withLock {
                            decrypted = emptyMap()
                            _items.value = emptyList()
                        }
                    }
                }
        }
    }

    fun item(id: String): VaultItem? = _items.value.firstOrNull { item -> item.id == id }

    suspend fun pendingItemCount(): Int =
        readCache().pending.distinctBy(PendingOperation::itemId).size

    suspend fun create(content: VaultItemContent): String =
        UUID.randomUUID().toString().also { id ->
            enqueue(PendingOperationType.CREATE, id, encrypt(id, content))
        }

    suspend fun update(id: String, content: VaultItemContent) =
        enqueue(PendingOperationType.REPLACE, id, encrypt(id, content))

    suspend fun delete(id: String) = enqueue(PendingOperationType.DELETE, id, data = null)

    fun requestSync() = scope.launch { sync() }

    suspend fun sync() {
        if (!keyHolder.isUnlocked.value ||
            sessionManager.state.value !is SessionState.SignedIn ||
            !syncLock.tryLock()
        ) return

        _syncStatus.value = SyncStatus.Syncing
        _syncStatus.value = try {
            var settled = false
            var round = 0
            while (!settled && round < MAX_SYNC_ROUNDS) {
                pull()
                settled = push()
                round++
            }
            if (settled) {
                pull()
                SyncStatus.Idle
            } else {
                SyncStatus.Failed(null)
            }
        } catch (_: AppException.Offline) {
            SyncStatus.Offline
        } catch (e: AppException) {
            SyncStatus.Failed(e.message)
        } finally {
            refreshView()
            syncLock.unlock()
        }
    }

    private suspend fun enqueue(type: PendingOperationType, id: String, data: String?) {
        mutateCache { cache ->
            VaultSyncMerger.enqueue(
                cache,
                PendingOperation(
                    itemId = id,
                    type = type,
                    data = data,
                    queuedAtEpochMillis = System.currentTimeMillis()
                )
            )
        }
        requestSync()
    }

    private suspend fun pull() {
        var cursor = readCache().latestEventId
        do {
            val response = runCatching {
                apiCall { api.sync(cursor) }
            }.getOrElse { e ->
                if (e !is AppException.Api || e.status != HTTP_NOT_FOUND || cursor == null) throw e
                cursor = null
                apiCall { api.sync(null) }
            }
            mutateCache { cache ->
                VaultSyncMerger.applyRemote(
                    cache,
                    RemoteChanges(
                        created = response.itemsCreated.map { item -> item.toCached() },
                        updated = response.itemsUpdated.map { item -> item.toCached() },
                        deleted = response.itemsDeleted.toSet(),
                        latestEventId = response.latestEventId,
                        snapshot = cursor == null,
                    ),
                    this::conflictCopy
                )
            }
            cursor = response.latestEventId
        } while (!response.fullSync && cursor != null)
    }

    private suspend fun push(): Boolean {
        while (true) {
            val cache = readCache()
            val operation = cache.pending.firstOrNull() ?: return true
            val head = cache.latestEventId

            val serverItem = runCatching {
                when (operation.type) {
                    PendingOperationType.CREATE ->
                        apiCall {
                            api.create(
                                operation.itemId,
                                VaultItemCreateRequest(requireNotNull(operation.data))
                            )
                        }.toCached()

                    PendingOperationType.REPLACE -> {
                        if (head == null) throw IllegalStateException("Cannot replace without a cursor")
                        apiCall {
                            api.replace(
                                operation.itemId,
                                VaultItemReplaceRequest(requireNotNull(operation.data), head)
                            )
                        }.toCached()
                    }

                    PendingOperationType.DELETE -> {
                        if (head == null) throw IllegalStateException("Cannot delete without a cursor")
                        apiCall { api.delete(operation.itemId, VaultItemDeleteRequest(head)) }
                        null
                    }
                }
            }.getOrElse { e ->
                if (e !is AppException.Api) throw e
                when (e.status) {
                    HTTP_CONFLICT -> {
                        if (operation.type == PendingOperationType.CREATE) {
                            conflictCopy(operation, false)?.let { copy ->
                                mutateCache { current -> VaultSyncMerger.enqueue(current, copy) }
                            }
                        }
                        return false
                    }

                    HTTP_NOT_FOUND -> {
                        mutateCache { current -> current.copy(latestEventId = null) }
                        return false
                    }

                    else -> throw e
                }
            }

            mutateCache { current -> VaultSyncMerger.onPushed(current, operation, serverItem) }
        }
    }

    private fun conflictCopy(
        operation: PendingOperation,
        shouldRename: Boolean = true
    ): PendingOperation? {
        val data = operation.data ?: return null
        val content = decrypt(operation.itemId, data) ?: return null
        val copyId = UUID.randomUUID().toString()
        val newContent = if (shouldRename) {
            content.copy(name = context.getString(R.string.vault_conflict_copy_name, content.name))
        } else {
            content
        }
        return PendingOperation(
            itemId = copyId,
            type = PendingOperationType.CREATE,
            data = keyHolder.withKey { key ->
                cipher.encrypt(
                    key,
                    json.encodeToString(newContent).toByteArray(StandardCharsets.UTF_8),
                    associatedData(copyId)
                )
            } ?: return null,
            queuedAtEpochMillis = System.currentTimeMillis(),
        )
    }

    private suspend fun encrypt(id: String, content: VaultItemContent): String =
        withContext(Dispatchers.Default) {
            json.encodeToString(content).toByteArray(StandardCharsets.UTF_8).let { plaintext ->
                try {
                    keyHolder.withKey { key ->
                        cipher.encrypt(
                            key,
                            plaintext,
                            associatedData(id)
                        )
                    }?.also { envelope ->
                        if (envelope.length > MAX_ITEM_BYTES) {
                            throw AppException.Local(LocalFailure.ITEM_TOO_LARGE)
                        }
                    } ?: throw AppException.Local(LocalFailure.NO_LOCAL_ACCOUNT)
                } finally {
                    plaintext.fill(0)
                }
            }
        }

    private fun decrypt(id: String, data: String): VaultItemContent? =
        keyHolder.withKey { key -> cipher.decrypt(key, data, associatedData(id)) }
            ?.runCatching {
                try {
                    json.decodeFromString<VaultItemContent>(toString(StandardCharsets.UTF_8))
                } finally {
                    fill(0)
                }
            }?.getOrNull()

    private suspend fun readCache(): VaultCache = cacheLock.withLock { loadCache() }

    private suspend fun mutateCache(transform: (VaultCache) -> VaultCache) {
        cacheLock.withLock {
            withContext(Dispatchers.IO) {
                val updated = transform(loadCache())
                cacheStore.write(updated)
                publish(updated)
            }
        }
    }

    private suspend fun refreshView() = cacheLock.withLock {
        withContext(Dispatchers.IO) { publish(loadCache()) }
    }

    private suspend fun loadCache(): VaultCache = withContext(Dispatchers.IO) {
        val email = localAccountStore.readAccount()?.email.orEmpty()
        cacheStore.read()?.takeIf { cache -> cache.email == email } ?: VaultCache(email = email)
    }

    private fun publish(cache: VaultCache) {
        if (!keyHolder.isUnlocked.value) return
        val merged = LinkedHashMap<String, Pair<CachedVaultItem, Boolean>>()
        cache.items.forEach { item -> merged[item.id] = item to false }
        cache.pending.forEach { operation ->
            when (operation.type) {
                PendingOperationType.DELETE -> merged.remove(operation.itemId)
                else -> {
                    val base = merged[operation.itemId]?.first
                    val changedAt = Instant.ofEpochMilli(operation.queuedAtEpochMillis).toString()
                    merged[operation.itemId] = CachedVaultItem(
                        id = operation.itemId,
                        data = requireNotNull(operation.data),
                        createdAt = base?.createdAt ?: changedAt,
                        updatedAt = changedAt,
                    ) to true
                }
            }
        }

        val nextDecrypted = HashMap<String, Pair<String, VaultItemContent?>>()
        val visible = merged.values.mapNotNull { (item, pending) ->
            val content = decrypted[item.id]
                ?.takeIf { (data, _) -> data == item.data }
                ?.second
                ?: decrypt(item.id, item.data)
            nextDecrypted[item.id] = item.data to content
            content?.let {
                VaultItem(
                    id = item.id,
                    content = it,
                    createdAt = item.createdAt.toInstantOrNull(),
                    updatedAt = item.updatedAt.toInstantOrNull(),
                    pendingSync = pending,
                )
            }
        }
        decrypted = nextDecrypted
        _items.value = visible
    }

    private fun VaultItemDto.toCached() =
        CachedVaultItem(id = id, data = data, createdAt = createdAt, updatedAt = updatedAt)

    private fun String?.toInstantOrNull(): Instant? =
        this?.runCatching { let(Instant::parse) }?.getOrNull()

    private companion object {
        const val HTTP_NOT_FOUND = 404
        const val HTTP_CONFLICT = 409
        const val MAX_SYNC_ROUNDS = 3
        const val MAX_ITEM_BYTES = 32 * 1024

        fun associatedData(itemId: String) = "v1/spm/vault-item/$itemId"
    }
}
