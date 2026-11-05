package hu.urvdvy.android.secure_password_manager.ui.feature.auth.register

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.api.auth.PendingRegistration
import hu.urvdvy.android.secure_password_manager.api.auth.RegistrationRequest
import hu.urvdvy.android.secure_password_manager.ui.common.CodeField
import hu.urvdvy.android.secure_password_manager.ui.common.EmailField
import hu.urvdvy.android.secure_password_manager.ui.common.ErrorText
import hu.urvdvy.android.secure_password_manager.ui.common.FormScreen
import hu.urvdvy.android.secure_password_manager.ui.common.PasswordField
import hu.urvdvy.android.secure_password_manager.ui.common.ProgressButton
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme

@Composable
fun RegisterScreen(
    onBackToLogin: () -> Unit,
    onEmailAlreadyRegistered: (email: String) -> Unit,
    viewModel: RegisterViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()

    LaunchedEffect(state.alreadyRegisteredEmail) {
        state.alreadyRegisteredEmail?.let { email ->
            viewModel.resetState()
            onEmailAlreadyRegistered(email)
        }
    }

    BackHandler(enabled = !state.inProgress) {
        if (state.pending != null) {
            viewModel.backToForm()
        } else {
            viewModel.resetState()
            onBackToLogin()
        }
    }

    RegisterScreenContent(
        state = state,
        onBackToLogin = {
            viewModel.resetState()
            onBackToLogin()
        },
        onEmailChange = viewModel::onEmailChange,
        onPasswordChange = viewModel::onPasswordChange,
        onConfirmationChange = viewModel::onConfirmationChange,
        onCodeChange = viewModel::onCodeChange,
        onRegister = viewModel::register,
        onVerify = viewModel::verify,
        onResendCode = { viewModel.resendCode() },
    )
}

@Composable
private fun RegisterScreenContent(
    modifier: Modifier = Modifier,
    state: RegisterUiState,
    onBackToLogin: () -> Unit,
    onEmailChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onConfirmationChange: (String) -> Unit,
    onCodeChange: (String) -> Unit,
    onRegister: () -> Unit,
    onVerify: () -> Unit,
    onResendCode: () -> Unit,
) {
    if (state.pending != null) {
        FormScreen(
            icon = R.drawable.ic_key,
            title = stringResource(R.string.verify_email_title),
            subtitle = stringResource(R.string.verify_email_body, state.email.trim()),
        ) {
            ErrorText(state.error)
            state.info?.let { info ->
                Text(
                    text = info.resolve(),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodyMedium,
                    textAlign = TextAlign.Center,
                    modifier = modifier.fillMaxWidth(),
                )
            }
            CodeField(
                value = state.code,
                onValueChange = onCodeChange,
                enabled = !state.inProgress,
                onDone = onVerify,
            )
            ProgressButton(
                text = stringResource(R.string.verify_email_action),
                onClick = onVerify,
                enabled = state.code.length == 6,
                inProgress = state.inProgress,
            )
            TextButton(
                onClick = onResendCode,
                enabled = !state.inProgress,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.resend_code))
            }
        }
    } else {
        FormScreen(
            icon = R.drawable.ic_key,
            title = stringResource(R.string.register_title),
            subtitle = stringResource(R.string.register_subtitle),
        ) {
            ErrorText(state.error)
            val emailError = state.showValidation && !state.emailValid
            EmailField(
                value = state.email,
                onValueChange = onEmailChange,
                enabled = !state.inProgress,
                isError = emailError,
                supportingText = if (emailError) stringResource(R.string.register_email_invalid) else null,
            )
            val tooShort = state.showValidation && !state.passwordLongEnough
            PasswordField(
                value = state.password,
                onValueChange = onPasswordChange,
                label = stringResource(R.string.field_master_password),
                enabled = !state.inProgress,
                isError = tooShort,
                supportingText = pluralStringResource(
                    R.plurals.register_password_too_short,
                    RegisterUiState.MIN_PASSWORD_LENGTH,
                    RegisterUiState.MIN_PASSWORD_LENGTH,
                ),
                imeAction = ImeAction.Next,
            )
            val mismatch = state.showValidation && !state.passwordsMatch
            PasswordField(
                value = state.confirmation,
                onValueChange = onConfirmationChange,
                label = stringResource(R.string.field_confirm_password),
                enabled = !state.inProgress,
                isError = mismatch,
                supportingText = if (mismatch) stringResource(R.string.register_password_mismatch) else null,
                onImeAction = onRegister,
            )
            ProgressButton(
                text = stringResource(R.string.register_action),
                onClick = onRegister,
                enabled = state.email.isNotBlank() &&
                        state.password.isNotEmpty() &&
                        state.confirmation.isNotEmpty(),
                inProgress = state.inProgress,
            )
            if (state.inProgress) {
                Text(stringResource(R.string.register_in_progress))
            }
            TextButton(
                onClick = onBackToLogin,
                enabled = !state.inProgress,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(stringResource(R.string.register_have_account))
            }
        }
    }
}

private val previewPending = PendingRegistration(
    request = RegistrationRequest(
        email = "preview@example.com",
        salt = "",
        verifier = "",
    ),
    verificationToken = "preview-verification-token",
)

@Composable
private fun PreviewRegisterScreen(state: RegisterUiState) {
    SecurePasswordManagerTheme(dynamicColor = false) {
        RegisterScreenContent(
            state = state,
            onBackToLogin = {},
            onEmailChange = {},
            onPasswordChange = {},
            onConfirmationChange = {},
            onCodeChange = {},
            onRegister = {},
            onVerify = {},
            onResendCode = {},
        )
    }
}

@Preview(name = "Empty", group = "Register", showBackground = true)
@Composable
private fun RegisterEmptyPreview() = PreviewRegisterScreen(RegisterUiState())

@Preview(name = "Filled", group = "Register", showBackground = true)
@Composable
private fun RegisterFilledPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
    )
)

@Preview(name = "Validation errors", group = "Register", showBackground = true)
@Composable
private fun RegisterValidationErrorsPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "not an email",
        password = "short",
        confirmation = "different",
        showValidation = true,
    )
)

@Preview(name = "In progress", group = "Register", showBackground = true)
@Composable
private fun RegisterInProgressPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
        inProgress = true,
    )
)

@Preview(name = "Server error", group = "Register", showBackground = true)
@Composable
private fun RegisterServerErrorPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
        error = UiText.Resource(R.string.error_offline),
    )
)

@Preview(name = "Empty", group = "Register - Email verification", showBackground = true)
@Composable
private fun RegisterEmailVerificationEmptyPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
        pending = previewPending,
    )
)

@Preview(name = "Filled", group = "Register - Email verification", showBackground = true)
@Composable
private fun RegisterEmailVerificationFilledPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
        code = "123456",
        pending = previewPending,
    )
)

@Preview(name = "In progress", group = "Register - Email verification", showBackground = true)
@Composable
private fun RegisterEmailVerificationInProgressPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
        code = "123456",
        pending = previewPending,
        inProgress = true,
    )
)

@Preview(name = "Server error", group = "Register - Email verification", showBackground = true)
@Composable
private fun RegisterEmailVerificationServerErrorPreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
        code = "123456",
        pending = previewPending,
        error = UiText.Resource(R.string.error_offline),
    )
)

@Preview(name = "Resent code", group = "Register - Email verification", showBackground = true)
@Composable
private fun RegisterEmailVerificationResentCodePreview() = PreviewRegisterScreen(
    RegisterUiState(
        email = "preview@example.com",
        password = "Test . Password . 123",
        confirmation = "Test . Password . 123",
        code = "123456",
        pending = previewPending,
        info = UiText.Resource(R.string.code_sent, "preview@example.com"),
    )
)
