package hu.urvdvy.android.secure_password_manager.ui.feature.unlock

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.ui.common.ErrorText
import hu.urvdvy.android.secure_password_manager.ui.common.FormScreen
import hu.urvdvy.android.secure_password_manager.ui.common.PasswordField
import hu.urvdvy.android.secure_password_manager.ui.common.ProgressButton
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.rememberBiometricPromptLauncher
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme

@Composable
fun UnlockScreen(
    email: String,
    viewModel: UnlockViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val biometricEnabled by viewModel.biometricEnabled.collectAsStateWithLifecycle()
    val launcher = rememberBiometricPromptLauncher()

    val title = stringResource(R.string.biometric_unlock_title)
    val subtitle = stringResource(R.string.biometric_unlock_subtitle)
    val negative = stringResource(R.string.biometric_use_password)
    val promptBiometrics: () -> Unit = {
        viewModel.biometricCipher()
            ?.let { cipher ->
                launcher.authenticate(
                    title,
                    subtitle,
                    negative,
                    cipher,
                    onSuccess = viewModel::onBiometricAuthenticated
                )
            }
    }

    var autoPrompted by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(biometricEnabled) {
        if (biometricEnabled && !autoPrompted) {
            autoPrompted = true
            promptBiometrics()
        }
    }

    UnlockScreenContent(
        email = email,
        state = state,
        biometricEnabled = biometricEnabled,
        onPasswordChange = viewModel::onPasswordChange,
        onUnlock = viewModel::unlockWithPassword,
        onBiometricClick = promptBiometrics,
        onLogout = viewModel::requestLogout,
        onConfirmLogout = viewModel::logout,
        onDismissLogout = viewModel::dismissLogout,
    )
}

@Composable
private fun UnlockScreenContent(
    email: String,
    state: UnlockUiState,
    biometricEnabled: Boolean,
    onPasswordChange: (String) -> Unit,
    onUnlock: () -> Unit,
    onBiometricClick: () -> Unit,
    onLogout: () -> Unit,
    onConfirmLogout: () -> Unit,
    onDismissLogout: () -> Unit,
) {
    state.confirmLogoutPending?.let { pending ->
        AlertDialog(
            onDismissRequest = onDismissLogout,
            title = { Text(stringResource(R.string.settings_logout_title)) },
            text = {
                if (pending > 0) {
                    Text(pluralStringResource(R.plurals.settings_logout_pending, pending, pending))
                }
            },
            confirmButton = {
                TextButton(onClick = onConfirmLogout) { Text(stringResource(R.string.action_logout)) }
            },
            dismissButton = {
                TextButton(onClick = onDismissLogout) { Text(stringResource(R.string.action_cancel)) }
            },
        )
    }

    FormScreen(
        icon = R.drawable.ic_lock,
        title = stringResource(R.string.unlock_title),
        subtitle = stringResource(R.string.unlock_body, email),
    ) {
        ErrorText(state.error)
        PasswordField(
            value = state.password,
            onValueChange = onPasswordChange,
            label = stringResource(R.string.field_master_password),
            enabled = !state.inProgress,
            onImeAction = onUnlock,
        )
        ProgressButton(
            text = stringResource(R.string.unlock_action),
            onClick = onUnlock,
            enabled = state.password.isNotEmpty(),
            inProgress = state.inProgress,
        )
        if (biometricEnabled) {
            OutlinedButton(
                onClick = onBiometricClick,
                enabled = !state.inProgress,
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(
                    painterResource(R.drawable.ic_fingerprint),
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Text(
                    stringResource(R.string.unlock_biometric),
                    modifier = Modifier.padding(start = 8.dp)
                )
            }
        }
        TextButton(
            onClick = onLogout,
            enabled = !state.inProgress,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(stringResource(R.string.action_logout))
        }
    }
}

@Composable
private fun PreviewUnlockScreen(
    state: UnlockUiState,
    biometricEnabled: Boolean = false,
) {
    SecurePasswordManagerTheme(dynamicColor = false) {
        UnlockScreenContent(
            email = "preview@example.com",
            state = state,
            biometricEnabled = biometricEnabled,
            onPasswordChange = {},
            onUnlock = {},
            onBiometricClick = {},
            onLogout = {},
            onConfirmLogout = {},
            onDismissLogout = {},
        )
    }
}

@Preview(name = "Empty", group = "Unlock", showBackground = true)
@Composable
private fun UnlockEmptyPreview() = PreviewUnlockScreen(UnlockUiState())

@Preview(name = "Filled", group = "Unlock", showBackground = true)
@Composable
private fun UnlockFilledPreview() = PreviewUnlockScreen(
    UnlockUiState(password = "Test . Password . 123")
)

@Preview(name = "In progress", group = "Unlock", showBackground = true)
@Composable
private fun UnlockInProgressPreview() = PreviewUnlockScreen(
    UnlockUiState(password = "Test . Password . 123", inProgress = true)
)

@Preview(name = "Wrong password", group = "Unlock", showBackground = true)
@Composable
private fun UnlockWrongPasswordPreview() = PreviewUnlockScreen(
    UnlockUiState(
        password = "Test . Password . 123",
        error = UiText.Resource(R.string.error_wrong_password),
    )
)

@Preview(name = "Server error", group = "Unlock", showBackground = true)
@Composable
private fun UnlockServerErrorPreview() = PreviewUnlockScreen(
    UnlockUiState(error = UiText.Resource(R.string.error_offline))
)

@Preview(name = "Logout", group = "Unlock", showBackground = true)
@Composable
private fun UnlockLogoutPreview() = PreviewUnlockScreen(
    UnlockUiState(confirmLogoutPending = 0)
)

@Preview(name = "Logout with pending changes", group = "Unlock", showBackground = true)
@Composable
private fun UnlockLogoutWithPendingChangesPreview() = PreviewUnlockScreen(
    UnlockUiState(confirmLogoutPending = 3)
)

@Preview(name = "Available", group = "Unlock - Biometrics", showBackground = true)
@Composable
private fun UnlockBiometricAvailablePreview() = PreviewUnlockScreen(
    state = UnlockUiState(),
    biometricEnabled = true,
)

@Preview(name = "Unlock failed", group = "Unlock - Biometrics", showBackground = true)
@Composable
private fun UnlockBiometricFailedPreview() = PreviewUnlockScreen(
    state = UnlockUiState(error = UiText.Resource(R.string.error_biometric_unavailable)),
    biometricEnabled = true,
)
