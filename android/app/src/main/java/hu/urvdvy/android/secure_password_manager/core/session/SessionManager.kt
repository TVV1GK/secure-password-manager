package hu.urvdvy.android.secure_password_manager.core.session

import hu.urvdvy.android.secure_password_manager.core.network.PersistentCookieJar
import hu.urvdvy.android.secure_password_manager.core.storage.EncryptedSessionStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton

sealed interface SessionState {
    data object Restoring : SessionState
    data class SignedOut(val reason: SessionEndReason? = null) : SessionState
    data class SecondFactorRequired(val challenge: SecondFactorChallenge) : SessionState
    data class SignedIn(val email: String) : SessionState
}

enum class SessionEndReason {
    SECOND_FACTOR_EXPIRED,
}

@Singleton
class SessionManager @Inject constructor(
    private val cookieJar: PersistentCookieJar,
    private val store: EncryptedSessionStore,
) {

    private val _state = MutableStateFlow<SessionState>(SessionState.Restoring)
    val state: StateFlow<SessionState> = _state.asStateFlow()

    private val restoreRequested = AtomicBoolean(false)

    fun restore() {
        if (!restoreRequested.compareAndSet(false, true)) {
            return
        }

        _state.value = try {
            cookieJar.restore()
            if (!cookieJar.hasCookies()) {
                SessionState.SignedOut()
            } else {
                val challenge = store.readSecondFactorChallenge()
                when {
                    challenge != null -> SessionState.SecondFactorRequired(challenge)

                    else -> store.readAccountEmail()
                        ?.takeIf { email -> email.isNotBlank() }
                        ?.let(SessionState::SignedIn)
                        ?: SessionState.SignedOut()
                }
            }
        } catch (_: Exception) {
            SessionState.SignedOut()
        }
    }

    fun beginSecondFactor(challenge: SecondFactorChallenge) {
        store.writeSecondFactorChallenge(challenge)
        _state.value = SessionState.SecondFactorRequired(challenge)
    }

    fun markAuthenticated(email: String) {
        store.writeSecondFactorChallenge(null)
        store.writeAccountEmail(email)
        _state.value = SessionState.SignedIn(email)
    }

    fun clear(reason: SessionEndReason? = null) {
        cookieJar.clear()
        store.clear()
        _state.value = SessionState.SignedOut(reason)
    }

    fun onUnauthenticated() {
        clear(
            reason = if (_state.value is SessionState.SecondFactorRequired) {
                SessionEndReason.SECOND_FACTOR_EXPIRED
            } else {
                null
            }
        )
    }
}
