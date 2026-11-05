package hu.urvdvy.android.secure_password_manager.ui.route

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.compose.rememberNavController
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
            is AppState.SignedIn -> key(state.email) { SignedInFlow(state) }
        }
    }
}

@Composable
private fun SignedInFlow(state: AppState.SignedIn) {
    val navController = rememberNavController()
    val saveableStateHolder = rememberSaveableStateHolder()
    when (state) {
        is AppState.Locked -> UnlockScreen(email = state.email)
        is AppState.Unlocked -> saveableStateHolder.SaveableStateProvider(MAIN_SCREEN_STATE_KEY) {
            MainScreen(navController = navController)
        }
    }
}

@Composable
private fun SignedOutFlow(reason: SessionEndReason?) {
    var registering by rememberSaveable { mutableStateOf(false) }
    var alreadyRegisteredEmail by rememberSaveable { mutableStateOf<String?>(null) }
    if (registering) {
        RegisterScreen(
            onBackToLogin = { registering = false },
            onEmailAlreadyRegistered = { email ->
                alreadyRegisteredEmail = email
                registering = false
            },
        )
    } else {
        LoginScreen(
            endReason = reason,
            alreadyRegisteredEmail = alreadyRegisteredEmail,
            onDismissAlreadyRegistered = { alreadyRegisteredEmail = null },
            onCreateAccount = { registering = true },
        )
    }
}

private const val MAIN_SCREEN_STATE_KEY = "main"
