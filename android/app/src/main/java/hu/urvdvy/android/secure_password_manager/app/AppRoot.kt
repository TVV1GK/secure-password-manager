package hu.urvdvy.android.secure_password_manager.app

import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.feature.restoring.ui.RestoringScreen

@Composable
fun AppRoot(
    modifier: Modifier = Modifier,
    viewModel: AppViewModel = hiltViewModel(),
) {
    val appState by viewModel.appState.collectAsStateWithLifecycle()

    Surface(modifier = modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        when (appState) {
            AppState.Restoring -> RestoringScreen()
            is AppState.SignedOut -> throw NotImplementedError()
            is AppState.SecondFactor -> throw NotImplementedError()
            is AppState.Locked -> throw NotImplementedError()
            is AppState.Unlocked -> throw NotImplementedError()
        }
    }
}
