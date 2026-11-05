package hu.urvdvy.android.secure_password_manager.ui.feature.auth.login

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.tooling.preview.Preview
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.session.SessionEndReason
import hu.urvdvy.android.secure_password_manager.ui.common.EmailField
import hu.urvdvy.android.secure_password_manager.ui.common.ErrorText
import hu.urvdvy.android.secure_password_manager.ui.common.FormScreen
import hu.urvdvy.android.secure_password_manager.ui.common.PasswordField
import hu.urvdvy.android.secure_password_manager.ui.common.ProgressButton
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme

@Composable
fun LoginScreen(
    endReason: SessionEndReason?,
    alreadyRegisteredEmail: String?,
    onDismissAlreadyRegistered: () -> Unit,
    onCreateAccount: () -> Unit,
    viewModel: LoginViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()

    LaunchedEffect(alreadyRegisteredEmail) {
        alreadyRegisteredEmail?.let(viewModel::onEmailChange)
    }

    LoginScreenContent(
        state = state,
        endReason = endReason,
        alreadyRegisteredEmail = alreadyRegisteredEmail,
        onDismissAlreadyRegistered = onDismissAlreadyRegistered,
        onCreateAccount = {
            viewModel.resetState()
            onCreateAccount()
        },
        onEmailChange = viewModel::onEmailChange,
        onPasswordChange = viewModel::onPasswordChange,
        onLogin = viewModel::login,
    )
}

@Composable
private fun LoginScreenContent(
    state: LoginUiState,
    endReason: SessionEndReason?,
    alreadyRegisteredEmail: String?,
    onDismissAlreadyRegistered: () -> Unit,
    onCreateAccount: () -> Unit,
    onEmailChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onLogin: () -> Unit,
) {
    alreadyRegisteredEmail?.let { email ->
        AlertDialog(
            onDismissRequest = onDismissAlreadyRegistered,
            title = { Text(stringResource(R.string.login_email_in_use_title)) },
            text = { Text(stringResource(R.string.login_email_in_use_body, email)) },
            confirmButton = {
                TextButton(onClick = onDismissAlreadyRegistered) {
                    Text(stringResource(R.string.action_ok))
                }
            },
        )
    }

    FormScreen(
        icon = R.drawable.ic_lock,
        title = stringResource(R.string.login_title),
        subtitle = stringResource(R.string.login_subtitle),
    ) {
        val notice = when (endReason) {
            SessionEndReason.SESSION_EXPIRED -> UiText.Resource(R.string.login_session_expired)
            SessionEndReason.SECOND_FACTOR_EXPIRED -> UiText.Resource(R.string.login_second_factor_expired)
            else -> null
        }
        ErrorText(state.error ?: notice)

        EmailField(
            value = state.email,
            onValueChange = onEmailChange,
            enabled = !state.inProgress
        )
        PasswordField(
            value = state.password,
            onValueChange = onPasswordChange,
            label = stringResource(R.string.field_master_password),
            enabled = !state.inProgress,
            imeAction = ImeAction.Done,
            onImeAction = onLogin,
        )
        ProgressButton(
            text = stringResource(R.string.login_action),
            onClick = onLogin,
            enabled = state.canSubmit,
            inProgress = state.inProgress,
        )
        if (state.inProgress) {
            Text(stringResource(R.string.login_in_progress))
        }
        TextButton(
            onClick = onCreateAccount,
            enabled = !state.inProgress,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(stringResource(R.string.login_create_account))
        }
    }
}

@Composable
private fun PreviewLoginScreen(
    state: LoginUiState,
    endReason: SessionEndReason? = null,
    alreadyRegisteredEmail: String? = null,
) {
    SecurePasswordManagerTheme(dynamicColor = false) {
        LoginScreenContent(
            state = state,
            endReason = endReason,
            alreadyRegisteredEmail = alreadyRegisteredEmail,
            onDismissAlreadyRegistered = {},
            onEmailChange = {},
            onPasswordChange = {},
            onLogin = {},
            onCreateAccount = {},
        )
    }
}

@Preview(name = "Empty", group = "Login", showBackground = true)
@Composable
private fun LoginEmptyPreview() = PreviewLoginScreen(LoginUiState())

@Preview(name = "Filled", group = "Login", showBackground = true)
@Composable
private fun LoginFilledPreview() = PreviewLoginScreen(
    LoginUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
    )
)

@Preview(name = "In progress", group = "Login", showBackground = true)
@Composable
private fun LoginInProgressPreview() = PreviewLoginScreen(
    LoginUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        inProgress = true,
    )
)

@Preview(name = "Server error", group = "Login", showBackground = true)
@Composable
private fun LoginServerErrorPreview() = PreviewLoginScreen(
    LoginUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        error = UiText.Resource(R.string.error_offline),
    )
)

@Preview(name = "Session expired", group = "Login", showBackground = true)
@Composable
private fun LoginSessionExpiredPreview() = PreviewLoginScreen(
    state = LoginUiState(email = "preview@example.com"),
    endReason = SessionEndReason.SESSION_EXPIRED,
)

@Preview(name = "Email already in use", group = "Login", showBackground = true)
@Composable
private fun LoginEmailAlreadyInUsePreview() = PreviewLoginScreen(
    state = LoginUiState(email = "preview@example.com"),
    alreadyRegisteredEmail = "preview@example.com",
)
