package hu.urvdvy.android.secure_password_manager.ui.feature.auth.login

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.api.auth.AuthRepository
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.toUiText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

data class LoginUiState(
    val email: String = "",
    val password: String = "",
    val inProgress: Boolean = false,
    val error: UiText? = null,
) {
    val canSubmit: Boolean get() = email.isNotBlank() && password.isNotEmpty() && !inProgress
}

@HiltViewModel
class LoginViewModel @Inject constructor(
    private val authRepository: AuthRepository,
) : ViewModel() {

    private val _state = MutableStateFlow(LoginUiState())
    val state: StateFlow<LoginUiState> = _state.asStateFlow()

    fun onEmailChange(value: String) = _state.update { uiState ->
        uiState.copy(email = value, error = null)
    }

    fun onPasswordChange(value: String) = _state.update { uiState ->
        uiState.copy(password = value, error = null)
    }

    fun login() =
        _state.value
            .takeIf { current -> current.canSubmit }
            ?.run {
                _state.update { uiState -> uiState.copy(inProgress = true, error = null) }
                viewModelScope.launch {
                    runCatching {
                        authRepository.login(email, password)
                        resetState()
                    }.onFailure { e ->
                        _state.update { uiState ->
                            uiState.copy(
                                inProgress = false,
                                error = e.toUiText()
                            )
                        }
                    }
                }
            }

    fun resetState() {
        _state.value = LoginUiState()
    }
}
