package hu.urvdvy.android.secure_password_manager.ui.feature.unlock

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.api.auth.AuthRepository
import hu.urvdvy.android.secure_password_manager.api.vault.VaultRepository
import hu.urvdvy.android.secure_password_manager.core.security.BiometricKeyManager
import hu.urvdvy.android.secure_password_manager.core.security.VaultUnlocker
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.toUiText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.crypto.Cipher
import javax.inject.Inject

data class UnlockUiState(
    val password: String = "",
    val inProgress: Boolean = false,
    val error: UiText? = null,
    val confirmLogoutPending: Int? = null,
)

@HiltViewModel
class UnlockViewModel @Inject constructor(
    private val unlocker: VaultUnlocker,
    private val biometricKeyManager: BiometricKeyManager,
    private val authRepository: AuthRepository,
    private val vaultRepository: VaultRepository,
) : ViewModel() {

    private val _state = MutableStateFlow(UnlockUiState())
    val state: StateFlow<UnlockUiState> = _state.asStateFlow()

    val biometricEnabled: StateFlow<Boolean> = biometricKeyManager.isEnabled

    fun onPasswordChange(value: String) = _state.update { uiState ->
        uiState.copy(password = value, error = null)
    }

    fun unlockWithPassword() =
        _state.value.password
            .takeIf { password -> password.isNotEmpty() && !_state.value.inProgress }
            ?.let { password ->
                _state.update { uiState -> uiState.copy(inProgress = true, error = null) }
                viewModelScope.launch {
                    runCatching {
                        unlocker.unlockWithPassword(password)
                        resetState()
                    }.onFailure { e ->
                        _state.update { it.copy(inProgress = false, error = e.toUiText()) }
                    }
                }
            }

    fun biometricCipher(): Cipher? = biometricKeyManager.createUnlockCipher()

    fun onBiometricAuthenticated(cipher: Cipher): Result<Unit> = runCatching {
        unlocker.unlockWithBiometrics(cipher)
    }.onFailure { e -> _state.update { uiState -> uiState.copy(error = e.toUiText()) } }

    fun requestLogout() = viewModelScope.launch {
        vaultRepository.pendingItemCount().let { pending ->
            _state.update { uiState -> uiState.copy(confirmLogoutPending = pending) }
        }
    }

    fun dismissLogout() = _state.update { uiState -> uiState.copy(confirmLogoutPending = null) }

    fun logout() {
        _state.update { uiState -> uiState.copy(inProgress = true, confirmLogoutPending = null) }
        viewModelScope.launch {
            authRepository.logout()
            resetState()
        }
    }

    fun resetState() {
        _state.value = UnlockUiState()
    }
}
