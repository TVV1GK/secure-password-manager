package hu.urvdvy.android.secure_password_manager.ui.feature.vault.item.editor

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.api.vault.VaultItemContent
import hu.urvdvy.android.secure_password_manager.api.vault.VaultRepository
import hu.urvdvy.android.secure_password_manager.core.crypto.PasswordGenerator
import hu.urvdvy.android.secure_password_manager.core.crypto.TotpParameters
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.toUiText
import hu.urvdvy.android.secure_password_manager.ui.route.main.EditItemRoute
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

data class ItemEditorUiState(
    val name: String = "",
    val username: String = "",
    val password: String = "",
    val urls: List<String> = listOf(""),
    val totp: String = "",
    val showValidation: Boolean = false,
    val saving: Boolean = false,
    val error: UiText? = null,
    val missing: Boolean = false,
) {
    val nameValid: Boolean get() = name.isNotBlank()
    val totpValid: Boolean get() = totp.isBlank() || TotpParameters.parse(totp) != null
}

data class GeneratorUiState(
    val length: Int = PasswordGenerator.DEFAULT_LENGTH,
    val includeSpecialCharacters: Boolean = true,
    val preview: String = "",
)

@HiltViewModel
class ItemEditorViewModel @Inject constructor(
    savedStateHandle: SavedStateHandle,
    private val repository: VaultRepository,
    private val passwordGenerator: PasswordGenerator,
) : ViewModel() {

    val itemId: String? = savedStateHandle.get<String>(ITEM_ID_ARGUMENT)

    private val _state = MutableStateFlow(ItemEditorUiState())
    val state: StateFlow<ItemEditorUiState> = _state.asStateFlow()

    private val _generator = MutableStateFlow<GeneratorUiState?>(null)
    val generator: StateFlow<GeneratorUiState?> = _generator.asStateFlow()

    private val _saved = Channel<Unit>(Channel.BUFFERED)
    val saved: Flow<Unit> = _saved.receiveAsFlow()

    init {
        if (itemId != null) {
            _state.value = repository.item(itemId)?.run {
                ItemEditorUiState(
                    name = content.name,
                    username = content.username,
                    password = content.password,
                    urls = content.urls.ifEmpty { listOf("") },
                    totp = content.totp.orEmpty(),
                )
            } ?: ItemEditorUiState(missing = true)
        }
    }

    fun onNameChange(value: String) = _state.update { uiState ->
        uiState.copy(name = value, error = null)
    }

    fun onUsernameChange(value: String) = _state.update { uiState ->
        uiState.copy(username = value, error = null)
    }

    fun onPasswordChange(value: String) = _state.update { uiState ->
        uiState.copy(password = value, error = null)
    }

    fun onTotpChange(value: String) = _state.update { uiState ->
        uiState.copy(totp = value, error = null)
    }

    fun onUrlChange(index: Int, value: String) = _state.update { uiState ->
        uiState.copy(urls = uiState.urls.mapIndexed { position, url ->
            if (position == index) value else url
        })
    }

    fun addUrl() = _state.update { uiState -> uiState.copy(urls = uiState.urls + "") }

    fun removeUrl(index: Int) = _state.update { uiState ->
        uiState.copy(urls = uiState.urls.filterIndexed { position, _ -> position != index }
            .ifEmpty { listOf("") })
    }

    fun openGenerator() {
        _generator.value = GeneratorUiState().let { genUiState ->
            genUiState.copy(preview = generate(genUiState))
        }
    }

    fun onGeneratorLengthChange(length: Int) = _generator.update { genUiState ->
        genUiState?.copy(length = length)?.let { newGenUiState ->
            newGenUiState.copy(preview = generate(newGenUiState))
        }
    }

    fun onGeneratorSpecialChange(include: Boolean) = _generator.update { genUiState ->
        genUiState?.copy(includeSpecialCharacters = include)?.let { newGenUiState ->
            newGenUiState.copy(preview = generate(newGenUiState))
        }
    }

    fun regenerate() = _generator.update { genUiState ->
        genUiState?.copy(preview = generate(genUiState))
    }

    fun useGeneratedPassword() = _generator.value?.preview?.let { preview ->
        _state.update { uiState -> uiState.copy(password = preview) }
        _generator.value = null
    }


    fun dismissGenerator() {
        _generator.value = null
    }

    fun save() {
        val current = _state.value
        if (current.saving) return
        if (!current.nameValid || !current.totpValid) {
            _state.update { uiState -> uiState.copy(showValidation = true) }
            return
        }

        val content = VaultItemContent(
            name = current.name.trim(),
            username = current.username.trim(),
            password = current.password,
            urls = current.urls.map(String::trim).filter(String::isNotEmpty),
            totp = current.totp.trim().ifEmpty { null },
        )
        _state.update { uiState -> uiState.copy(saving = true, error = null) }
        viewModelScope.launch {
            runCatching {
                itemId?.let { id -> repository.update(id, content) } ?: repository.create(content)
                _state.value =
                    if (itemId == null) ItemEditorUiState() else _state.value.copy(saving = false)
                _saved.send(Unit)
            }.onFailure { e ->
                _state.update { uiState -> uiState.copy(saving = false, error = e.toUiText()) }
            }
        }
    }

    private fun generate(settings: GeneratorUiState): String =
        passwordGenerator.generate(settings.length, settings.includeSpecialCharacters)

    companion object {
        val ITEM_ID_ARGUMENT = EditItemRoute::itemId.name
    }
}
