package hu.urvdvy.android.secure_password_manager.api.vault

import hu.urvdvy.android.secure_password_manager.core.storage.CachedVaultItem
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperation
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperationType
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperationType.CREATE
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperationType.DELETE
import hu.urvdvy.android.secure_password_manager.core.storage.PendingOperationType.REPLACE
import hu.urvdvy.android.secure_password_manager.core.storage.VaultCache
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultSyncMergerTest {

    private fun item(id: String, data: String = "data-$id") = CachedVaultItem(id = id, data = data)

    private fun operation(
        id: String,
        type: PendingOperationType,
        data: String? = "local-$id",
        queuedAt: Long = 0
    ) = PendingOperation(
        itemId = id,
        type = type,
        data = if (type == DELETE) null else data,
        queuedAtEpochMillis = queuedAt
    )

    private fun cache(
        items: List<CachedVaultItem> = emptyList(),
        pending: List<PendingOperation> = emptyList(),
        latestEventId: String? = "event-1",
    ) = VaultCache(email = EMAIL, latestEventId = latestEventId, items = items, pending = pending)

    private fun changes(
        created: List<CachedVaultItem> = emptyList(),
        updated: List<CachedVaultItem> = emptyList(),
        deleted: Set<String> = emptySet(),
        latestEventId: String? = "event-2",
        snapshot: Boolean = false,
    ) = RemoteChanges(created, updated, deleted, latestEventId, snapshot)

    private class RecordingConflictCopy : (PendingOperation, Boolean) -> PendingOperation? {
        val calls = mutableListOf<Pair<PendingOperation, Boolean>>()
        var result: (PendingOperation) -> PendingOperation? = { original ->
            original.copy(itemId = "copy-of-${original.itemId}", type = CREATE)
        }

        override fun invoke(operation: PendingOperation, shouldRename: Boolean): PendingOperation? {
            calls += operation to shouldRename
            return result(operation)
        }
    }

    private val noConflicts: (PendingOperation, Boolean) -> PendingOperation? = { _, _ ->
        throw AssertionError("No conflict copy was expected.")
    }

    // region enqueue

    @Test
    fun enqueueAppendsAnOperationForANewItem() {
        val existing = operation("a", REPLACE)
        val created = operation("b", CREATE)

        val result = VaultSyncMerger.enqueue(cache(pending = listOf(existing)), created)

        assertEquals(listOf(existing, created), result.pending)
    }

    @Test
    fun enqueueDropsBothOperationsWhenACreatedItemIsDeleted() {
        val existing = operation("a", CREATE)
        val deleted = operation("a", DELETE)

        val result = VaultSyncMerger.enqueue(cache(pending = listOf(existing)), deleted)

        assertTrue(result.pending.isEmpty())
    }

    @Test
    fun enqueueReplacesAPendingReplaceWithADelete() {
        val existing = operation("a", REPLACE)
        val deleted = operation("a", DELETE)

        val result = VaultSyncMerger.enqueue(cache(pending = listOf(existing)), deleted)

        assertEquals(listOf(deleted), result.pending)
    }

    @Test
    fun enqueueKeepsAPendingCreateAsACreateWithTheNewData() {
        val existing = operation("a", CREATE, data = "v1")
        val replaced = operation("a", REPLACE, data = "v2", queuedAt = 5)

        val result = VaultSyncMerger.enqueue(cache(pending = listOf(existing)), replaced)

        assertEquals(listOf(operation("a", CREATE, data = "v2", queuedAt = 5)), result.pending)
    }

    @Test
    fun enqueueReplacesAPendingReplaceWithTheNewerReplace() {
        val existing = operation("a", REPLACE, data = "v1")
        val replaced = operation("a", REPLACE, data = "v2")

        val result = VaultSyncMerger.enqueue(cache(pending = listOf(existing)), replaced)

        assertEquals(listOf(replaced), result.pending)
    }

    @Test
    fun enqueueKeepsTheQueueOrderWhenReplacingAnOperation() {
        val existing1 = operation("a", REPLACE)
        val existing2 = operation("b", REPLACE)
        val existing3 = operation("c", REPLACE)
        val replaced2 = operation("b", REPLACE, data = "v2")

        val result = VaultSyncMerger.enqueue(
            cache(pending = listOf(existing1, existing2, existing3)),
            replaced2
        )

        assertEquals(listOf(existing1, replaced2, existing3), result.pending)
    }

    @Test
    fun enqueueLeavesTheItemsUntouched() {
        val items = listOf(item("a"))

        val result = VaultSyncMerger.enqueue(cache(items = items), operation("a", REPLACE))

        assertEquals(items, result.items)
    }

    // endregion

    // region applyRemote

    @Test
    fun applyRemoteAddsUpdatesAndRemovesItems() {
        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a"), item("b"))),
            changes(
                created = listOf(item("c")),
                updated = listOf(item("a", "new")),
                deleted = setOf("b")
            ),
            noConflicts,
        )

        assertEquals(listOf(item("a", "new"), item("c")), result.items)
        assertEquals("event-2", result.latestEventId)
    }

    @Test
    fun applyRemoteKeepsTheLatestEventIdWhenTheServerSendsNone() {
        val result =
            VaultSyncMerger.applyRemote(cache(), changes(latestEventId = null), noConflicts)

        assertEquals("event-1", result.latestEventId)
    }

    @Test
    fun applyRemoteIgnoresDeletionsOfUnknownItems() {
        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a"))),
            changes(deleted = setOf("unknown")),
            noConflicts,
        )

        assertEquals(listOf(item("a")), result.items)
    }

    @Test
    fun applyRemoteKeepsPendingOperationsOfUntouchedItems() {
        val pending = listOf(
            operation("a", REPLACE),
            operation("b", CREATE),
            operation("c", DELETE)
        )

        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a"), item("c")), pending = pending),
            changes(created = listOf(item("x"))),
            noConflicts,
        )

        assertEquals(pending, result.pending)
    }

    @Test
    fun applyRemoteDropsAPendingOperationTheServerAlreadyHas() {
        val result = VaultSyncMerger.applyRemote(
            cache(
                pending = listOf(
                    operation("a", CREATE, data = "same"),
                    operation("b", REPLACE, data = "same")
                )
            ),
            changes(
                created = listOf(item("a", "same")),
                updated = listOf(item("b", "same")),
            ),
            noConflicts,
        )

        assertTrue(result.pending.isEmpty())
    }

    @Test
    fun applyRemoteCopiesAPendingCreateThatCollidesWithoutRenaming() {
        val conflictCopy = RecordingConflictCopy()
        val pendingCreate = operation("a", CREATE, data = "local")
        val changed = item("a", "remote")

        val result = VaultSyncMerger.applyRemote(
            cache(pending = listOf(pendingCreate)),
            changes(created = listOf(changed)),
            conflictCopy,
        )

        assertEquals(listOf(pendingCreate to false), conflictCopy.calls)
        assertEquals(listOf(pendingCreate.copy(itemId = "copy-of-a")), result.pending)
        assertEquals(listOf(changed), result.items)
    }

    @Test
    fun applyRemoteKeepsAPendingCreateWhenTheIdIsDeletedRemotely() {
        val pendingCreate = operation("a", CREATE)

        val result = VaultSyncMerger.applyRemote(
            cache(pending = listOf(pendingCreate)),
            changes(deleted = setOf("a")),
            noConflicts,
        )

        assertEquals(listOf(pendingCreate), result.pending)
    }

    @Test
    fun applyRemoteCopiesAPendingReplaceThatConflictsWithARemoteUpdate() {
        val conflictCopy = RecordingConflictCopy()
        val pendingReplace = operation("a", REPLACE, data = "local")

        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a", "base")), pending = listOf(pendingReplace)),
            changes(updated = listOf(item("a", "remote"))),
            conflictCopy,
        )

        assertEquals(listOf(pendingReplace to true), conflictCopy.calls)
        assertEquals(listOf(operation("copy-of-a", CREATE, "local")), result.pending)
        assertEquals(listOf(item("a", "remote")), result.items)
    }

    @Test
    fun applyRemoteCopiesAPendingReplaceWhenTheItemIsDeletedRemotely() {
        val conflictCopy = RecordingConflictCopy()
        val pendingReplace = operation("a", REPLACE, "local")

        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a")), pending = listOf(pendingReplace)),
            changes(deleted = setOf("a")),
            conflictCopy,
        )

        assertEquals(listOf(pendingReplace to true), conflictCopy.calls)
        assertEquals(listOf(operation("copy-of-a", CREATE, "local")), result.pending)
        assertTrue(result.items.isEmpty())
    }

    @Test
    fun applyRemoteDropsTheOperationWhenNoConflictCopyCanBeMade() {
        val conflictCopy = RecordingConflictCopy().apply { result = { null } }

        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a")), pending = listOf(operation("a", REPLACE))),
            changes(updated = listOf(item("a", "remote"))),
            conflictCopy,
        )

        assertTrue(result.pending.isEmpty())
    }

    @Test
    fun applyRemoteLetsARemoteUpdateWinOverAPendingDelete() {
        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a")), pending = listOf(operation("a", DELETE))),
            changes(updated = listOf(item("a", "remote"))),
            noConflicts,
        )

        assertTrue(result.pending.isEmpty())
        assertEquals(listOf(item("a", "remote")), result.items)
    }

    @Test
    fun applyRemoteDropsAPendingDeleteOfARemotelyDeletedItem() {
        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a")), pending = listOf(operation("a", DELETE))),
            changes(deleted = setOf("a")),
            noConflicts,
        )

        assertTrue(result.pending.isEmpty())
        assertTrue(result.items.isEmpty())
    }

    @Test
    fun applyRemoteSnapshotRemovesItemsMissingFromTheSnapshot() {
        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a"), item("b"))),
            changes(updated = listOf(item("b", "remote")), snapshot = true),
            noConflicts,
        )

        assertEquals(listOf(item("b", "remote")), result.items)
    }

    @Test
    fun applyRemoteSnapshotIgnoresTheDeletedSet() {
        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("a"))),
            changes(updated = listOf(item("a")), deleted = setOf("a"), snapshot = true),
            noConflicts,
        )

        assertEquals(listOf(item("a")), result.items)
    }

    @Test
    fun applyRemoteSnapshotKeepsLocalCreatesAndCopiesOrphanedReplaces() {
        val conflictCopy = RecordingConflictCopy()
        val pendingCreate = operation("new", CREATE)
        val pendingReplace = operation("gone", REPLACE)

        val result = VaultSyncMerger.applyRemote(
            cache(items = listOf(item("gone")), pending = listOf(pendingCreate, pendingReplace)),
            changes(snapshot = true),
            conflictCopy,
        )

        assertEquals(listOf(pendingReplace to true), conflictCopy.calls)
        assertEquals(listOf("new", "copy-of-gone"), result.pending.map(PendingOperation::itemId))
        assertTrue(result.items.isEmpty())
    }

    // endregion

    // region onPushed

    @Test
    fun onPushedStoresTheCreatedItemAndClearsTheOperation() {
        val pushed = operation("a", CREATE)

        val result =
            VaultSyncMerger.onPushed(cache(pending = listOf(pushed)), pushed, item("a", "server"))

        assertEquals(listOf(item("a", "server")), result.items)
        assertTrue(result.pending.isEmpty())
    }

    @Test
    fun onPushedReplacesTheExistingItemWithTheServerVersion() {
        val pushed = operation("a", REPLACE)

        val result = VaultSyncMerger.onPushed(
            cache(items = listOf(item("a", "old"), item("b")), pending = listOf(pushed)),
            pushed,
            item("a", "server"),
        )

        assertEquals(listOf(item("b"), item("a", "server")), result.items)
        assertTrue(result.pending.isEmpty())
    }

    @Test
    fun onPushedKeepsTheItemsWhenTheServerReturnsNothing() {
        val pushed = operation("a", REPLACE)
        val items = listOf(item("a"))

        val result =
            VaultSyncMerger.onPushed(cache(items = items, pending = listOf(pushed)), pushed, null)

        assertEquals(items, result.items)
        assertTrue(result.pending.isEmpty())
    }

    @Test
    fun onPushedRemovesADeletedItem() {
        val pushed = operation("a", DELETE)

        val result = VaultSyncMerger.onPushed(
            cache(items = listOf(item("a"), item("b")), pending = listOf(pushed)),
            pushed,
            item("a"),
        )

        assertEquals(listOf(item("b")), result.items)
        assertTrue(result.pending.isEmpty())
    }

    @Test
    fun onPushedKeepsANewerOperationQueuedDuringThePush() {
        val pushed = operation("a", REPLACE, data = "v1")
        val newer = operation("a", REPLACE, data = "v2", queuedAt = 10)

        val result =
            VaultSyncMerger.onPushed(cache(pending = listOf(newer)), pushed, item("a", "v1"))

        assertEquals(listOf(newer), result.pending)
        assertEquals(listOf(item("a", "v1")), result.items)
    }

    @Test
    fun onPushedLeavesOtherOperationsQueued() {
        val pushed = operation("a", CREATE)
        val other = operation("b", REPLACE)

        val result =
            VaultSyncMerger.onPushed(cache(pending = listOf(pushed, other)), pushed, item("a"))

        assertEquals(listOf(other), result.pending)
    }

    // endregion

    private companion object {
        const val EMAIL = "test@example.com"
    }
}
