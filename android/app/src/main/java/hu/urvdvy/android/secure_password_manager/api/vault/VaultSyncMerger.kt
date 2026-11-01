package hu.urvdvy.android.secure_password_manager.api.vault

import hu.urvdvy.android.secure_password_manager.core.storage.CachedVaultItem
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperation
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperationType
import hu.urvdvy.android.secure_password_manager.core.storage.VaultCache

data class RemoteChanges(
    val created: List<CachedVaultItem>,
    val updated: List<CachedVaultItem>,
    val deleted: Set<String>,
    val latestEventId: String?,
    val snapshot: Boolean = false,
)

object VaultSyncMerger {

    fun enqueue(cache: VaultCache, operation: PendingOperation): VaultCache {
        val existing = cache.pending.firstOrNull { pending -> pending.itemId == operation.itemId }
        val merged: PendingOperation? = when {
            existing == null -> operation

            operation.type == PendingOperationType.DELETE ->
                if (existing.type == PendingOperationType.CREATE) null else operation

            existing.type == PendingOperationType.CREATE -> operation.copy(
                type = PendingOperationType.CREATE,
            )

            else -> operation
        }
        return cache.copy(pending = cache.pending.replaceFor(operation.itemId, merged))
    }

    fun applyRemote(
        cache: VaultCache,
        changes: RemoteChanges,
        conflictCopy: (PendingOperation, Boolean) -> PendingOperation?,
    ): VaultCache {
        val items = LinkedHashMap<String, CachedVaultItem>()
        cache.items.forEach { item -> items[item.id] = item }
        val remoteById = (changes.created + changes.updated).associateBy { item -> item.id }
        val deleted = if (changes.snapshot) {
            (cache.items.map(CachedVaultItem::id) + cache.pending.map(PendingOperation::itemId))
                .toSet() - remoteById.keys
        } else {
            changes.deleted
        }

        deleted.forEach(items::remove)
        remoteById.values.forEach { item -> items[item.id] = item }

        val pending = cache.pending.mapNotNull { operation ->
            val remote = remoteById[operation.itemId]
            val deletedRemotely = operation.itemId in deleted
            when {
                remote == null && !deletedRemotely -> operation

                remote != null && operation.type != PendingOperationType.DELETE && remote.data == operation.data ->
                    null

                operation.type == PendingOperationType.CREATE ->
                    if (remote != null) {
                        conflictCopy(operation, false)
                    } else {
                        operation
                    }

                operation.type == PendingOperationType.REPLACE ->
                    if (remote == null) {
                        conflictCopy(operation, true)
                    } else {
                        operation
                    }

                else -> null
            }
        }

        return cache.copy(
            items = items.values.toList(),
            pending = pending,
            latestEventId = changes.latestEventId ?: cache.latestEventId,
        )
    }


    fun onPushed(
        cache: VaultCache,
        pushed: PendingOperation,
        serverItem: CachedVaultItem?,
    ): VaultCache {
        val items = when (pushed.type) {
            PendingOperationType.DELETE -> cache.items.filterNot { item -> item.id == pushed.itemId }
            else -> serverItem?.let { item ->
                cache.items.filterNot { cacheItem -> cacheItem.id == item.id } + item
            } ?: cache.items
        }

        val current = cache.pending.firstOrNull { operation -> operation.itemId == pushed.itemId }
        val remaining = if (current == null || current == pushed) null else current

        return cache.copy(
            items = items,
            pending = cache.pending.replaceFor(pushed.itemId, remaining)
        )
    }

    private fun List<PendingOperation>.replaceFor(
        itemId: String,
        replacement: PendingOperation?
    ): List<PendingOperation> {
        val index = indexOfFirst { operation -> operation.itemId == itemId }
        return when {
            index < 0 -> if (replacement == null) this else this + replacement
            replacement == null -> filterIndexed { position, _ -> position != index }
            else -> mapIndexed { position, operation -> if (position == index) replacement else operation }
        }
    }
}
