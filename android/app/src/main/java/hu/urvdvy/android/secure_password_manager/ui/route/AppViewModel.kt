package hu.urvdvy.android.secure_password_manager.ui.route

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.core.security.VaultKeyHolder
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import hu.urvdvy.android.secure_password_manager.core.session.SessionEndReason
import hu.urvdvy.android.secure_password_manager.core.session.SessionManager
import hu.urvdvy.android.secure_password_manager.core.session.SessionState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

sealed interface AppState {
    data object Restoring : AppState
    data class SignedOut(val reason: SessionEndReason?) : AppState
    data class SecondFactor(val challenge: SecondFactorChallenge) : AppState

    sealed interface SignedIn : AppState {
        val email: String
    }

    data class Locked(override val email: String) : SignedIn
    data class Unlocked(override val email: String) : SignedIn
}

@HiltViewModel
class AppViewModel @Inject constructor(
    private val sessionManager: SessionManager,
    keyHolder: VaultKeyHolder,
) : ViewModel() {

    val appState: StateFlow<AppState> =
        combine(sessionManager.state, keyHolder.isUnlocked) { session, unlocked ->
            when (session) {
                SessionState.Restoring -> AppState.Restoring
                is SessionState.SignedOut -> AppState.SignedOut(session.reason)
                is SessionState.SecondFactorRequired -> AppState.SecondFactor(session.challenge)
                is SessionState.SignedIn -> {
                    if (unlocked) AppState.Unlocked(session.email)
                    else AppState.Locked(session.email)
                }
            }
        }.stateIn(viewModelScope, SharingStarted.Eagerly, AppState.Restoring)

    init {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { sessionManager.restore() }
        }
    }
}
