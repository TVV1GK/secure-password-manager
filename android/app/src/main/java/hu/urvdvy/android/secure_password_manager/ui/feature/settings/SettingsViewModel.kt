package hu.urvdvy.android.secure_password_manager.ui.feature.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.api.auth.AuthRepository
import hu.urvdvy.android.secure_password_manager.api.twofactor.TotpEnrollmentResponse
import hu.urvdvy.android.secure_password_manager.api.twofactor.TwoFactorRepository
import hu.urvdvy.android.secure_password_manager.api.twofactor.TwoFactorSettingsDto
import hu.urvdvy.android.secure_password_manager.api.vault.VaultItem
import hu.urvdvy.android.secure_password_manager.api.vault.VaultRepository
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.core.preference.AutoLockTimeout
import hu.urvdvy.android.secure_password_manager.core.preference.Language
import hu.urvdvy.android.secure_password_manager.core.preference.ThemeMode
import hu.urvdvy.android.secure_password_manager.core.security.BiometricKeyManager
import hu.urvdvy.android.secure_password_manager.core.security.SensitiveClipboard
import hu.urvdvy.android.secure_password_manager.core.security.VaultKeyHolder
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import hu.urvdvy.android.secure_password_manager.core.session.SessionManager
import hu.urvdvy.android.secure_password_manager.core.session.SessionState
import hu.urvdvy.android.secure_password_manager.core.storage.SettingsStore
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.toUiText
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import javax.crypto.Cipher
import javax.inject.Inject

sealed interface TwoFactorState {
    data object Loading : TwoFactorState
    data class Loaded(val settings: TwoFactorSettingsDto) : TwoFactorState {
        fun anyMethod(): Boolean = settings.totp || settings.email
    }

    data class Unavailable(val error: UiText) : TwoFactorState
}

sealed interface SettingsDialog {
    data class TotpEnrollment(
        val enrollment: TotpEnrollmentResponse,
        val code: String = "",
        val inProgress: Boolean = false,
        val error: UiText? = null,
    ) : SettingsDialog

    data class EmailEnrollment(
        val token: String?,
        val code: String = "",
        val inProgress: Boolean = false,
        val error: UiText? = null,
        val info: UiText? = null,
    ) : SettingsDialog

    data class RecoveryCodes(val codes: List<String>) : SettingsDialog
    data class ConfirmDisable(val method: SecondFactorChallenge.Method) : SettingsDialog
    data object ConfirmRegenerate : SettingsDialog
    data object ChooseAutoLock : SettingsDialog
    data object ChooseLanguage : SettingsDialog
    data object ChooseTheme : SettingsDialog
    data object ConfirmLogout : SettingsDialog
}

@HiltViewModel
class SettingsViewModel @Inject constructor(
    sessionManager: SessionManager,
    vaultRepository: VaultRepository,
    private val twoFactorRepository: TwoFactorRepository,
    private val authRepository: AuthRepository,
    private val settingsStore: SettingsStore,
    private val biometricKeyManager: BiometricKeyManager,
    private val keyHolder: VaultKeyHolder,
    private val clipboard: SensitiveClipboard,
) : ViewModel() {

    val email: StateFlow<String> = sessionManager.state
        .map { state -> (state as? SessionState.SignedIn)?.email.orEmpty() }
        .stateIn(viewModelScope, SharingStarted.Eagerly, "")

    val pendingChanges: StateFlow<Int> = vaultRepository.items
        .map { items -> items.count(VaultItem::pendingSync) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), 0)

    val biometricAvailable: Boolean = biometricKeyManager.isAvailable()
    val biometricEnabled: StateFlow<Boolean> = biometricKeyManager.isEnabled
    val autoLockTimeout: StateFlow<AutoLockTimeout> = settingsStore.autoLockTimeout

    private val _language = MutableStateFlow(Language.current())
    val language: StateFlow<Language> = _language.asStateFlow()

    val themeMode: StateFlow<ThemeMode> = settingsStore.themeMode

    private val _twoFactor = MutableStateFlow<TwoFactorState>(TwoFactorState.Loading)
    val twoFactor: StateFlow<TwoFactorState> = _twoFactor.asStateFlow()

    private val _dialog = MutableStateFlow<SettingsDialog?>(null)
    val dialog: StateFlow<SettingsDialog?> = _dialog.asStateFlow()

    private val _busy = MutableStateFlow(false)
    val busy: StateFlow<Boolean> = _busy.asStateFlow()

    private val _messages = Channel<UiText>(Channel.BUFFERED)
    val messages: Flow<UiText> = _messages.receiveAsFlow()

    init {
        loadTwoFactor()
    }

    fun loadTwoFactor() {
        _twoFactor.value = TwoFactorState.Loading
        viewModelScope.launch {
            _twoFactor.value = runCatching {
                TwoFactorState.Loaded(twoFactorRepository.settings())
            }.getOrElse { e -> TwoFactorState.Unavailable(e.toUiText()) }
        }
    }

    fun onTotpToggle(enable: Boolean) {
        if (!enable) {
            _dialog.value = SettingsDialog.ConfirmDisable(SecondFactorChallenge.Method.TOTP)
        } else {
            busy {
                _dialog.value =
                    SettingsDialog.TotpEnrollment(twoFactorRepository.beginTotpEnrollment())
            }
        }
    }

    fun onEmailToggle(enable: Boolean) {
        if (!enable) {
            _dialog.value = SettingsDialog.ConfirmDisable(SecondFactorChallenge.Method.EMAIL)
        } else {
            busy {
                _dialog.value =
                    SettingsDialog.EmailEnrollment(twoFactorRepository.beginEmailEnrollment())
            }
        }
    }

    fun onEnrollmentCodeChange(code: String) = _dialog.update { dialog ->
        when (dialog) {
            is SettingsDialog.TotpEnrollment -> dialog.copy(
                code = code.filter(Char::isDigit).take(dialog.enrollment.digits), error = null
            )

            is SettingsDialog.EmailEnrollment -> dialog.copy(
                code = code.filter(Char::isDigit).take(6), error = null
            )

            else -> throw IllegalStateException("Unexpected dialog type: $dialog")
        }
    }

    fun confirmTotpEnrollment() = (_dialog.value as? SettingsDialog.TotpEnrollment)
        ?.let { dialog ->
            dialog.copy(inProgress = true, error = null).also { newDialog ->
                _dialog.value = newDialog
            }
        }?.let { dialog ->
            viewModelScope.launch {
                runCatching {
                    _dialog.value = twoFactorRepository.confirmTotpEnrollment(dialog.code)
                        .takeIf { codes -> codes.isNotEmpty() }
                        ?.let(SettingsDialog::RecoveryCodes)
                    loadTwoFactor()
                }.onFailure { e ->
                    _dialog.value = dialog.copy(inProgress = false, error = e.toUiText())
                }
            }
        }

    fun resendEnrollmentEmail() {
        val dialog = _dialog.value as? SettingsDialog.EmailEnrollment ?: return
        val token = dialog.token ?: return
        val pending = dialog.copy(inProgress = true, error = null, info = null)
        _dialog.value = pending
        viewModelScope.launch {
            _dialog.value = runCatching {
                authRepository.resendEmailCode(token)
                pending.copy(
                    inProgress = false,
                    info = UiText.Resource(R.string.code_sent, email.value)
                )
            }.getOrElse { e ->
                pending.copy(
                    token = token.takeUnless { e is AppException.Api && e.status == HTTP_FORBIDDEN },
                    inProgress = false,
                    error = e.toUiText(),
                )
            }
        }
    }

    fun confirmEmailEnrollment() {
        val dialog = _dialog.value as? SettingsDialog.EmailEnrollment ?: return
        val token = dialog.token ?: return
        val pending = dialog.copy(inProgress = true, error = null, info = null)
        _dialog.value = pending
        viewModelScope.launch {
            runCatching {
                _dialog.value = twoFactorRepository.confirmEmailEnrollment(token, dialog.code)
                    .takeIf { codes -> codes.isNotEmpty() }
                    ?.let(SettingsDialog::RecoveryCodes)
                loadTwoFactor()
            }.onFailure { e ->
                val isTokenDead = e is AppException.Api && e.status in DEAD_EMAIL_TOKEN_STATUSES
                _dialog.value = pending.copy(
                    token = token.takeUnless { isTokenDead },
                    code = if (isTokenDead) "" else pending.code,
                    inProgress = false,
                    error = e.toUiText(),
                )
            }
        }
    }

    fun confirmDisable(method: SecondFactorChallenge.Method) {
        _dialog.value = null
        busy {
            twoFactorRepository.disable(method)
            loadTwoFactor()
        }
    }

    fun requestRegenerate() {
        _dialog.value = SettingsDialog.ConfirmRegenerate
    }

    fun confirmRegenerate() {
        _dialog.value = null
        busy {
            _dialog.value =
                SettingsDialog.RecoveryCodes(twoFactorRepository.regenerateRecoveryCodes())
            loadTwoFactor()
        }
    }

    fun copySecret(label: String, value: String) = clipboard.copy(label, value)

    fun biometricEnrollmentCipher(): Cipher? = biometricKeyManager.createEnrollmentCipher()

    fun completeBiometricEnrollment(cipher: Cipher) {
        val enrolled = keyHolder.withKey { key ->
            biometricKeyManager.completeEnrollment(cipher, key)
        } ?: false
        if (!enrolled) {
            biometricKeyManager.disable()
            _messages.trySend(UiText.Resource(R.string.error_biometric_unavailable))
        }
    }

    fun disableBiometrics() = biometricKeyManager.disable()

    fun showDialog(dialog: SettingsDialog) {
        _dialog.value = dialog
    }

    fun dismissDialog() {
        _dialog.value = null
    }

    fun setLanguage(language: Language) {
        _dialog.value = null
        language.apply()
        _language.value = language
    }

    fun setThemeMode(mode: ThemeMode) {
        _dialog.value = null
        settingsStore.setThemeMode(mode)
        mode.apply()
    }

    fun setAutoLockTimeout(timeout: AutoLockTimeout) {
        _dialog.value = null
        settingsStore.setAutoLockTimeout(timeout)
    }

    fun lockNow() = keyHolder.lock()

    fun logout() {
        _dialog.value = null
        busy { authRepository.logout() }
    }

    private fun busy(block: suspend () -> Unit) {
        if (_busy.value) return
        _busy.value = true
        viewModelScope.launch {
            runCatching { block() }.onFailure { e -> _messages.send(e.toUiText()) }
            _busy.value = false
        }
    }

    private companion object {
        const val HTTP_FORBIDDEN = 403
        const val HTTP_TOO_MANY_REQUESTS = 429

        val DEAD_EMAIL_TOKEN_STATUSES = setOf(HTTP_FORBIDDEN, HTTP_TOO_MANY_REQUESTS)
    }
}
