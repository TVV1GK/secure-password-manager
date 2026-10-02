package hu.urvdvy.android.secure_password_manager.core.session

import hu.urvdvy.android.secure_password_manager.core.network.PersistentCookieJar
import hu.urvdvy.android.secure_password_manager.core.security.BiometricKeyManager
import hu.urvdvy.android.secure_password_manager.core.security.VaultKeyHolder
import hu.urvdvy.android.secure_password_manager.core.storage.LocalAccountStore
import hu.urvdvy.android.secure_password_manager.core.storage.SessionStore
import hu.urvdvy.android.secure_password_manager.core.storage.VaultCacheStore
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
    SESSION_EXPIRED,
}

@Singleton
class SessionManager @Inject constructor(
    private val cookieJar: PersistentCookieJar,
    private val sessionStore: SessionStore,
    private val localAccountStore: LocalAccountStore,
    private val vaultCacheStore: VaultCacheStore,
    private val biometricKeyManager: BiometricKeyManager,
    private val vaultKeyHolder: VaultKeyHolder,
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
                val challenge = sessionStore.readSecondFactorChallenge()
                when {
                    challenge != null -> SessionState.SecondFactorRequired(challenge)

                    else -> sessionStore.readAccountEmail()
                        ?.takeIf { email -> email.isNotBlank() }
                        ?.let(SessionState::SignedIn)
                        ?: SessionState.SignedOut()
                }
            }
        } catch (_: Exception) {
            SessionState.SignedOut()
        }
    }

    fun prepareLogin(email: String) {
        val previous = localAccountStore.readAccount()?.email ?: sessionStore.readAccountEmail()
        if (previous != null && previous != email) {
            wipeLocalAccountData()
        }
    }

    fun beginSecondFactor(challenge: SecondFactorChallenge) {
        sessionStore.writeSecondFactorChallenge(challenge)
        _state.value = SessionState.SecondFactorRequired(challenge)
    }

    fun markAuthenticated(email: String) {
        sessionStore.writeSecondFactorChallenge(null)
        sessionStore.writeAccountEmail(email)
        _state.value = SessionState.SignedIn(email)
    }

    fun clear(reason: SessionEndReason? = null) {
        cookieJar.clear()
        sessionStore.clear()
        wipeLocalAccountData()
        _state.value = SessionState.SignedOut(reason)
    }

    fun onUnauthenticated() {
        when (_state.value) {
            is SessionState.SecondFactorRequired -> clear(SessionEndReason.SECOND_FACTOR_EXPIRED)
            is SessionState.SignedIn -> clear(SessionEndReason.SESSION_EXPIRED)
            else -> Unit
        }
    }

    private fun wipeLocalAccountData() {
        vaultKeyHolder.lock()
        biometricKeyManager.disable()
        vaultCacheStore.clear()
        localAccountStore.clear()
    }
}
