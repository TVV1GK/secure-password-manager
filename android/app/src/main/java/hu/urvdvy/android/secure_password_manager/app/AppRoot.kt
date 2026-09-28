package hu.urvdvy.android.secure_password_manager.app

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.session.SessionState
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme

@Composable
fun AppRoot(
    modifier: Modifier = Modifier,
    viewModel: AppViewModel = hiltViewModel(),
) {
    val sessionState by viewModel.sessionState.collectAsStateWithLifecycle()

    when (val state = sessionState) {
        is SessionState.Restoring -> RestoringScreen(modifier = modifier)
        is SessionState.SignedOut -> return
        is SessionState.SecondFactorRequired -> return
        is SessionState.SignedIn -> return
    }
}

@Composable
private fun RestoringScreen(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.Center,
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            CircularProgressIndicator()
            Spacer(Modifier.height(16.dp))
            Text(
                text = stringResource(R.string.session_restoring),
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Preview(name = "Restoring Screen", showBackground = true)
@Composable
private fun RestoringScreenPreview() {
    SecurePasswordManagerTheme(dynamicColor = false) {
        RestoringScreen()
    }
}
