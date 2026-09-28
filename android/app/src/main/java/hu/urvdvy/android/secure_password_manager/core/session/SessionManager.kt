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
    data object SignedOut : SessionState
    data class SignedIn(val email: String) : SessionState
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

        val email = try {
            cookieJar.restore()
            store.readAccountEmail()
        } catch (_: Exception) {
            null
        }

        _state.value = if (email.isNullOrBlank() || !cookieJar.hasCookies()) {
            SessionState.SignedOut
        } else {
            SessionState.SignedIn(email)
        }
    }

    fun markAuthenticated(email: String) {
        store.writeAccountEmail(email)
        _state.value = SessionState.SignedIn(email)
    }

    fun clear() {
        cookieJar.clear()
        store.clear()
        _state.value = SessionState.SignedOut
    }
}
