package hu.urvdvy.android.secure_password_manager.ui.route

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.core.session.SessionEndReason
import hu.urvdvy.android.secure_password_manager.ui.feature.auth.login.LoginScreen
import hu.urvdvy.android.secure_password_manager.ui.feature.auth.register.RegisterScreen
import hu.urvdvy.android.secure_password_manager.ui.feature.auth.secondfactor.SecondFactorScreen
import hu.urvdvy.android.secure_password_manager.ui.feature.restore.RestoreScreen
import hu.urvdvy.android.secure_password_manager.ui.feature.unlock.UnlockScreen
import hu.urvdvy.android.secure_password_manager.ui.route.main.MainScreen

@Composable
fun AppRoot(
    modifier: Modifier = Modifier,
    viewModel: AppViewModel = hiltViewModel(),
) {
    val appState by viewModel.appState.collectAsStateWithLifecycle()

    Surface(modifier = modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        when (val state = appState) {
            AppState.Restoring -> RestoreScreen()
            is AppState.SignedOut -> SignedOutFlow(state.reason)
            is AppState.SecondFactor -> SecondFactorScreen(challenge = state.challenge)
            is AppState.Locked -> UnlockScreen(email = state.email)
            is AppState.Unlocked -> MainScreen()
        }
    }
}

@Composable
private fun SignedOutFlow(reason: SessionEndReason?) {
    var registering by rememberSaveable { mutableStateOf(false) }
    if (registering) {
        RegisterScreen(onBackToLogin = { registering = false })
    } else {
        LoginScreen(endReason = reason, onCreateAccount = { registering = true })
    }
}
