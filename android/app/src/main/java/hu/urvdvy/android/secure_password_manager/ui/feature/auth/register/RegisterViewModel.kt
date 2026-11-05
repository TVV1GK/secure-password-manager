package hu.urvdvy.android.secure_password_manager.ui.feature.auth.register

import android.util.Patterns
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.api.auth.AuthRepository
import hu.urvdvy.android.secure_password_manager.api.auth.PendingRegistration
import hu.urvdvy.android.secure_password_manager.api.auth.RegistrationOutcome
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.toUiText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

data class RegisterUiState(
    val email: String = "",
    val password: String = "",
    val confirmation: String = "",
    val code: String = "",
    val pending: PendingRegistration? = null,
    val showValidation: Boolean = false,
    val inProgress: Boolean = false,
    val error: UiText? = null,
    val info: UiText? = null,
    val alreadyRegisteredEmail: String? = null,
) {
    val emailValid: Boolean get() = Patterns.EMAIL_ADDRESS.matcher(email.trim()).matches()
    val passwordLongEnough: Boolean get() = password.length >= MIN_PASSWORD_LENGTH
    val passwordsMatch: Boolean get() = password == confirmation

    companion object {
        const val MIN_PASSWORD_LENGTH = 8
    }
}

@HiltViewModel
class RegisterViewModel @Inject constructor(
    private val authRepository: AuthRepository,
) : ViewModel() {

    private val _state = MutableStateFlow(RegisterUiState())
    val state: StateFlow<RegisterUiState> = _state.asStateFlow()

    fun onEmailChange(value: String) = _state.update { uiState ->
        uiState.copy(email = value, error = null)
    }

    fun onPasswordChange(value: String) = _state.update { uiState ->
        uiState.copy(password = value, error = null)
    }

    fun onConfirmationChange(value: String) = _state.update { uiState ->
        uiState.copy(confirmation = value, error = null)
    }

    fun onCodeChange(value: String) = _state.update { uiState ->
        uiState.copy(code = value.filter(Char::isDigit).take(6), error = null)
    }

    fun register() = _state.value.run {
        if (!emailValid || !passwordLongEnough || !passwordsMatch) {
            _state.update { uiState -> uiState.copy(showValidation = true) }
        } else {
            launchAction {
                when (val outcome = authRepository.register(email, password)) {
                    RegistrationOutcome.Registered -> loginAfterRegistration(email, password)

                    is RegistrationOutcome.EmailVerificationRequired -> _state.update { uiState ->
                        uiState.copy(pending = outcome.pending, code = "")
                    }
                }
            }
        }
    }

    fun verify() {
        val current = _state.value
        val pending = current.pending ?: return
        launchAction {
            authRepository.verifyEmailCode(pending.verificationToken, current.code)
            when (authRepository.completeRegistration(pending)) {
                RegistrationOutcome.Registered ->
                    loginAfterRegistration(current.email, current.password)

                is RegistrationOutcome.EmailVerificationRequired -> Unit
            }
        }
    }

    fun resendCode() = _state.value.pending?.run {
        launchAction {
            authRepository.resendEmailCode(verificationToken)
            _state.update { uiState ->
                uiState.copy(info = UiText.Resource(R.string.code_sent, uiState.email.trim()))
            }
        }
    }

    fun backToForm() = _state.update { uiState ->
        uiState.copy(pending = null, code = "", error = null, info = null)
    }

    private fun launchAction(block: suspend () -> Unit) {
        if (_state.value.inProgress) return
        _state.update { uiState -> uiState.copy(inProgress = true, error = null, info = null) }
        viewModelScope.launch {
            runCatching {
                block()
                _state.update { uiState -> uiState.copy(inProgress = false) }
            }.onFailure { e ->
                _state.update { uiState ->
                    if (e is AppException.Api && e.status == HTTP_CONFLICT) {
                        uiState.copy(
                            inProgress = false,
                            alreadyRegisteredEmail = uiState.email.trim()
                        )
                    } else {
                        uiState.copy(inProgress = false, error = e.toUiText())
                    }
                }
            }
        }
    }

    private suspend fun loginAfterRegistration(email: String, password: String) {
        authRepository.login(email, password)
        resetState()
    }

    fun resetState() {
        _state.value = RegisterUiState()
    }

    private companion object {
        const val HTTP_CONFLICT = 409
    }
}
