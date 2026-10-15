package hu.urvdvy.android.secure_password_manager.ui.feature.auth.secondfactor

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.api.auth.AuthRepository
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.toUiText
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.inject.Inject

data class SecondFactorUiState(
    val method: SecondFactorChallenge.Method? = null,
    val code: String = "",
    val emailToken: String? = null,
    val inProgress: Boolean = false,
    val error: UiText? = null,
    val info: UiText? = null,
)

@HiltViewModel
class SecondFactorViewModel @Inject constructor(
    private val authRepository: AuthRepository,
) : ViewModel() {

    private val _state = MutableStateFlow(SecondFactorUiState())
    val state: StateFlow<SecondFactorUiState> = _state.asStateFlow()

    fun selectMethod(method: SecondFactorChallenge.Method) = _state.update { uiState ->
        if (uiState.method == method) uiState else uiState.copy(
            method = method,
            code = "",
            error = null,
            info = null
        )
    }

    fun onCodeChange(code: String) = _state.update { uiState ->
        when (uiState.method) {
            SecondFactorChallenge.Method.EMAIL -> uiState.copy(
                code = code.filter(Char::isDigit).take(6), error = null
            )

            else -> uiState.copy(code = code.take(MAX_CODE_LENGTH), error = null)
        }
    }

    fun sendEmailCode() = launchAction {
        authRepository.initSecondFactorChallenge(SecondFactorChallenge.Method.EMAIL)
            .token?.let { token ->
                _state.update { uiState -> uiState.copy(emailToken = token) }
                authRepository.resendEmailCode(token)
            }
    }

    fun resendEmailCode(email: String): Unit = _state.value.emailToken?.let { token ->
        launchAction {
            runCatching {
                authRepository.resendEmailCode(token)
            }.onFailure { e ->
                if (e is AppException.Api && e.status == HTTP_FORBIDDEN) {
                    _state.update { uiState -> uiState.copy(emailToken = null, code = "") }
                }
            }.getOrThrow()
            _state.update { uiState ->
                uiState.copy(info = UiText.Resource(R.string.code_sent, email))
            }
        }
    } ?: sendEmailCode()

    fun submit(challenge: SecondFactorChallenge, method: SecondFactorChallenge.Method) =
        _state.value.takeIf { uiState -> uiState.code.isNotBlank() }?.let { current ->
            launchAction {
                runCatching {
                    authRepository.submitSecondFactor(
                        challenge,
                        method,
                        current.code,
                        current.emailToken
                    )
                    resetState()
                }.onFailure { e ->
                    if (e is AppException.Api &&
                        method == SecondFactorChallenge.Method.EMAIL &&
                        e.status in DEAD_EMAIL_TOKEN_STATUSES
                    ) {
                        _state.update { uiState -> uiState.copy(emailToken = null, code = "") }
                    }
                }.getOrThrow()
            }
        }

    fun cancel() = launchAction {
        authRepository.logout()
        resetState()
    }

    fun resetState() {
        _state.value = SecondFactorUiState()
    }

    private fun launchAction(block: suspend () -> Unit) {
        if (_state.value.inProgress) return
        _state.update { uiState -> uiState.copy(inProgress = true, error = null, info = null) }
        viewModelScope.launch {
            runCatching {
                block()
                _state.update { uiState -> uiState.copy(inProgress = false) }
            }.onFailure { e ->
                if (e is AppException.Api && e.status == HTTP_UNAUTHORIZED) {
                    resetState()
                } else {
                    _state.update { uiState ->
                        uiState.copy(inProgress = false, error = e.toUiText())
                    }
                }
            }
        }
    }

    private companion object {
        const val MAX_CODE_LENGTH = 32
        const val HTTP_UNAUTHORIZED = 401
        const val HTTP_FORBIDDEN = 403
        const val HTTP_TOO_MANY_REQUESTS = 429

        val DEAD_EMAIL_TOKEN_STATUSES = setOf(HTTP_FORBIDDEN, HTTP_TOO_MANY_REQUESTS)
    }
}
