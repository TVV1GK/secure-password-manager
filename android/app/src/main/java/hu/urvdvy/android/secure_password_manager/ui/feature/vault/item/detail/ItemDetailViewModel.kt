package hu.urvdvy.android.secure_password_manager.ui.feature.vault.item.detail

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.api.vault.VaultRepository
import hu.urvdvy.android.secure_password_manager.core.security.SensitiveClipboard
import hu.urvdvy.android.secure_password_manager.ui.route.main.ItemDetailRoute
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class ItemDetailViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val repository: VaultRepository,
    private val clipboard: SensitiveClipboard,
) : ViewModel() {

    private val itemId: String = checkNotNull(savedStateHandle[ITEM_ID_ARGUMENT])

    val item = repository.items.map { items -> items.firstOrNull { item -> item.id == itemId } }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), repository.item(itemId))

    fun copy(label: String, value: String, sensitive: Boolean) =
        clipboard.copy(label, value, sensitive)

    fun delete(onDeleted: () -> Unit) = viewModelScope.launch {
        repository.delete(itemId)
        onDeleted()
    }

    companion object {
        val ITEM_ID_ARGUMENT = ItemDetailRoute::itemId.name
    }
}
