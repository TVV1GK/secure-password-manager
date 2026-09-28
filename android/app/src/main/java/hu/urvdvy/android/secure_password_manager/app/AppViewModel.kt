package hu.urvdvy.android.secure_password_manager.app

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import hu.urvdvy.android.secure_password_manager.core.session.SessionManager
import hu.urvdvy.android.secure_password_manager.core.session.SessionState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

@HiltViewModel
class AppViewModel @Inject constructor(
    private val sessionManager: SessionManager,
) : ViewModel() {

    val sessionState: StateFlow<SessionState> = sessionManager.state

    init {
        viewModelScope.launch {
            withContext(Dispatchers.IO) { sessionManager.restore() }
        }
    }
}
