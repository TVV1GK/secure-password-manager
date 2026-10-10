package hu.urvdvy.android.secure_password_manager.ui.feature.vault

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.api.vault.SyncStatus
import hu.urvdvy.android.secure_password_manager.api.vault.VaultItem
import hu.urvdvy.android.secure_password_manager.api.vault.VaultRepository
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import java.text.Collator
import java.time.Instant
import java.util.Locale
import javax.inject.Inject

enum class VaultSortOrder {
    NAME_ASCENDING,
    NAME_DESCENDING,
    RECENTLY_UPDATED,
    RECENTLY_CREATED,
}

data class VaultUiState(
    val items: List<VaultItem> = emptyList(),
    val vaultIsEmpty: Boolean = true,
    val query: String = "",
    val sortOrder: VaultSortOrder = VaultSortOrder.NAME_ASCENDING,
    val syncStatus: SyncStatus = SyncStatus.Idle,
    val pendingChanges: Int = 0,
    val isRefreshing: Boolean = false,
)

@HiltViewModel
class VaultViewModel @Inject constructor(
    private val repository: VaultRepository,
    private val savedStateHandle: SavedStateHandle,
) : ViewModel() {

    private val query = savedStateHandle.getStateFlow(KEY_QUERY, "")
    private val sortOrder = savedStateHandle.getStateFlow(KEY_SORT, VaultSortOrder.NAME_ASCENDING)
    private val isRefreshing = MutableStateFlow(false)

    val state: StateFlow<VaultUiState> = combine(
        repository.items,
        query,
        sortOrder,
        repository.syncStatus,
        isRefreshing,
    ) { items, query, sortOrder, syncStatus, refreshing ->
        VaultUiState(
            items = items.filter { item -> item.matches(query) }
                .sortedWith(comparatorFor(sortOrder)),
            vaultIsEmpty = items.isEmpty(),
            query = query,
            sortOrder = sortOrder,
            syncStatus = syncStatus,
            pendingChanges = items.count(VaultItem::pendingSync),
            isRefreshing = refreshing,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), VaultUiState())

    private val _pendingRemoval = MutableStateFlow<VaultItem?>(null)
    val pendingRemoval: StateFlow<VaultItem?> = _pendingRemoval.asStateFlow()

    fun onQueryChange(value: String) {
        savedStateHandle[KEY_QUERY] = value
    }

    fun onSortOrderChange(order: VaultSortOrder) {
        savedStateHandle[KEY_SORT] = order
    }

    fun refresh() = viewModelScope.launch {
        isRefreshing.value = true
        try {
            repository.sync()
        } finally {
            isRefreshing.value = false
        }
    }

    fun syncQuietly() = repository.requestSync()

    fun requestRemoval(item: VaultItem) {
        _pendingRemoval.value = item
    }

    fun dismissRemoval() {
        _pendingRemoval.value = null
    }

    fun confirmRemoval() {
        val item = _pendingRemoval.value ?: return
        _pendingRemoval.value = null
        viewModelScope.launch { repository.delete(item.id) }
    }

    private fun VaultItem.matches(query: String): Boolean = query.trim().let { needle ->
        needle.isEmpty() ||
                content.name.contains(needle, ignoreCase = true) ||
                content.username.contains(needle, ignoreCase = true) ||
                content.urls.any { url -> url.contains(needle, ignoreCase = true) }
    }

    private fun comparatorFor(order: VaultSortOrder): Comparator<VaultItem> =
        Collator.getInstance(Locale.getDefault()).run {
            strength = Collator.SECONDARY
            Comparator<VaultItem> { first, second ->
                compare(
                    first.content.name,
                    second.content.name
                )
            }
        }.let { byName ->
            when (order) {
                VaultSortOrder.NAME_ASCENDING -> byName
                VaultSortOrder.NAME_DESCENDING -> byName.reversed()
                VaultSortOrder.RECENTLY_UPDATED -> compareByDescending<VaultItem> { item ->
                    item.updatedAt ?: Instant.EPOCH
                }.then(byName)

                VaultSortOrder.RECENTLY_CREATED -> compareByDescending<VaultItem> { item ->
                    item.createdAt ?: Instant.EPOCH
                }.then(byName)
            }
        }

    private companion object {
        const val KEY_QUERY = "vault.query"
        const val KEY_SORT = "vault.sort"
    }
}
