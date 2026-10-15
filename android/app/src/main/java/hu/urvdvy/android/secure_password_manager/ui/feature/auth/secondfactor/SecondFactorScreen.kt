package hu.urvdvy.android.secure_password_manager.ui.feature.auth.secondfactor

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import hu.urvdvy.android.secure_password_manager.ui.common.CodeField
import hu.urvdvy.android.secure_password_manager.ui.common.ErrorText
import hu.urvdvy.android.secure_password_manager.ui.common.FormScreen
import hu.urvdvy.android.secure_password_manager.ui.common.ProgressButton
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme

@Composable
fun SecondFactorScreen(
    challenge: SecondFactorChallenge,
    viewModel: SecondFactorViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()

    BackHandler(enabled = !state.inProgress) { viewModel.cancel() }

    SecondFactorScreenContent(
        state = state,
        challenge = challenge,
        onSelectMethod = viewModel::selectMethod,
        onCodeChange = viewModel::onCodeChange,
        onSendEmailCode = viewModel::sendEmailCode,
        onResendEmailCode = { email -> viewModel.resendEmailCode(email) },
        onSubmit = { method -> viewModel.submit(challenge, method) },
        onCancel = viewModel::cancel,
    )
}

@Composable
private fun SecondFactorScreenContent(
    modifier: Modifier = Modifier,
    state: SecondFactorUiState,
    challenge: SecondFactorChallenge,
    onSelectMethod: (SecondFactorChallenge.Method) -> Unit,
    onCodeChange: (String) -> Unit,
    onSendEmailCode: () -> Unit,
    onResendEmailCode: (String) -> Unit,
    onSubmit: (SecondFactorChallenge.Method) -> Unit,
    onCancel: () -> Unit,
) {
    val methods = challenge.availableMethods
    val method = state.method ?: methods.firstOrNull()?.also { method -> onSelectMethod(method) }

    FormScreen(
        icon = R.drawable.ic_key,
        title = stringResource(R.string.second_factor_title),
        subtitle = stringResource(R.string.second_factor_body, challenge.emailAddress),
    ) {
        if (method == null) {
            ErrorText(UiText.Resource(R.string.second_factor_no_methods))
        } else {
            if (methods.size > 1) {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    methods.forEachIndexed { index, option ->
                        SegmentedButton(
                            selected = option == method,
                            onClick = { onSelectMethod(option) },
                            shape = SegmentedButtonDefaults.itemShape(index, methods.size),
                            enabled = !state.inProgress,
                        ) {
                            Text(stringResource(option.label()), maxLines = 1)
                        }
                    }
                }
            }

            val needsEmailCode =
                method == SecondFactorChallenge.Method.EMAIL && state.emailToken == null
            Text(
                text = when (method) {
                    SecondFactorChallenge.Method.TOTP -> stringResource(R.string.second_factor_totp_hint)
                    SecondFactorChallenge.Method.EMAIL -> if (needsEmailCode) {
                        stringResource(R.string.second_factor_email_hint, challenge.emailAddress)
                    } else {
                        stringResource(R.string.email_enroll_body, challenge.emailAddress)
                    }

                    SecondFactorChallenge.Method.RECOVERY_CODE -> stringResource(R.string.second_factor_recovery_hint)
                },
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
                modifier = modifier.fillMaxWidth(),
            )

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

            if (needsEmailCode) {
                ProgressButton(
                    text = stringResource(R.string.second_factor_email_send),
                    onClick = onSendEmailCode,
                    inProgress = state.inProgress,
                )
            } else {
                val isNumeric = method != SecondFactorChallenge.Method.RECOVERY_CODE
                val isProgressEnabled = state.code.isNotBlank() &&
                        (method != SecondFactorChallenge.Method.EMAIL || state.code.length == 6)
                CodeField(
                    value = state.code,
                    onValueChange = onCodeChange,
                    numeric = isNumeric,
                    enabled = !state.inProgress,
                    onDone = { onSubmit(method) },
                )
                ProgressButton(
                    text = stringResource(R.string.second_factor_authenticate_action),
                    onClick = { onSubmit(method) },
                    enabled = isProgressEnabled,
                    inProgress = state.inProgress,
                )
                if (method == SecondFactorChallenge.Method.EMAIL) {
                    TextButton(
                        onClick = { onResendEmailCode(challenge.emailAddress) },
                        enabled = !state.inProgress
                    ) {
                        Text(stringResource(R.string.resend_code))
                    }
                }
            }
        }

        OutlinedButton(
            onClick = onCancel,
            enabled = !state.inProgress,
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(stringResource(R.string.action_cancel))
        }
    }
}

private fun SecondFactorChallenge.Method.label(): Int = when (this) {
    SecondFactorChallenge.Method.TOTP -> R.string.method_totp
    SecondFactorChallenge.Method.EMAIL -> R.string.method_email
    SecondFactorChallenge.Method.RECOVERY_CODE -> R.string.method_recovery
}

private val totpOnlyChallenge = SecondFactorChallenge(
    emailAddress = "preview@example.com",
    totpEnabled = true,
)

private val allMethodsChallenge = SecondFactorChallenge(
    emailAddress = "preview@example.com",
    totpEnabled = true,
    emailEnabled = true,
    recoveryEnabled = true,
    recoveryCodesRemaining = 8,
)

@Composable
private fun PreviewSecondFactorScreen(
    challenge: SecondFactorChallenge,
    state: SecondFactorUiState = SecondFactorUiState(),
) {
    SecurePasswordManagerTheme(dynamicColor = false) {
        SecondFactorScreenContent(
            state = state,
            challenge = challenge,
            onSelectMethod = {},
            onCodeChange = {},
            onSendEmailCode = {},
            onResendEmailCode = {},
            onSubmit = {},
            onCancel = {},
        )
    }
}

@Preview(name = "Empty", group = "Second factor", showBackground = true)
@Composable
private fun SecondFactorEmptyPreview() = PreviewSecondFactorScreen(totpOnlyChallenge)

@Preview(name = "Filled", group = "Second factor", showBackground = true)
@Composable
private fun SecondFactorFilledPreview() = PreviewSecondFactorScreen(
    challenge = totpOnlyChallenge,
    state = SecondFactorUiState(code = "123456"),
)

@Preview(name = "In progress", group = "Second factor", showBackground = true)
@Composable
private fun SecondFactorInProgressPreview() = PreviewSecondFactorScreen(
    challenge = totpOnlyChallenge,
    state = SecondFactorUiState(code = "123456", inProgress = true),
)

@Preview(name = "Server error", group = "Second factor", showBackground = true)
@Composable
private fun SecondFactorServerErrorPreview() = PreviewSecondFactorScreen(
    challenge = totpOnlyChallenge,
    state = SecondFactorUiState(
        code = "123456",
        error = UiText.Resource(R.string.error_offline),
    ),
)

@Preview(name = "Authenticator", group = "Second factor - Method picker", showBackground = true)
@Composable
private fun SecondFactorTotpMethodPreview() = PreviewSecondFactorScreen(
    challenge = allMethodsChallenge,
    state = SecondFactorUiState(code = "123456"),
)

@Preview(
    name = "Email, code not sent",
    group = "Second factor - Method picker",
    showBackground = true
)
@Composable
private fun SecondFactorEmailNotSentPreview() = PreviewSecondFactorScreen(
    challenge = allMethodsChallenge,
    state = SecondFactorUiState(method = SecondFactorChallenge.Method.EMAIL),
)

@Preview(name = "Email, sending", group = "Second factor - Method picker", showBackground = true)
@Composable
private fun SecondFactorEmailSendingPreview() = PreviewSecondFactorScreen(
    challenge = allMethodsChallenge,
    state = SecondFactorUiState(
        method = SecondFactorChallenge.Method.EMAIL,
        inProgress = true,
    ),
)

@Preview(name = "Email, code sent", group = "Second factor - Method picker", showBackground = true)
@Composable
private fun SecondFactorEmailSentPreview() = PreviewSecondFactorScreen(
    challenge = allMethodsChallenge,
    state = SecondFactorUiState(
        method = SecondFactorChallenge.Method.EMAIL,
        emailToken = "preview-email-token",
        info = UiText.Resource(R.string.code_sent, "preview@example.com"),
    ),
)

@Preview(
    name = "Email, code expired",
    group = "Second factor - Method picker",
    showBackground = true
)
@Composable
private fun SecondFactorEmailExpiredCodePreview() = PreviewSecondFactorScreen(
    challenge = allMethodsChallenge,
    state = SecondFactorUiState(
        method = SecondFactorChallenge.Method.EMAIL,
        error = UiText.Resource(R.string.error_generic),
    ),
)

@Preview(name = "Recovery code", group = "Second factor - Method picker", showBackground = true)
@Composable
private fun SecondFactorRecoveryCodePreview() = PreviewSecondFactorScreen(
    challenge = allMethodsChallenge,
    state = SecondFactorUiState(
        method = SecondFactorChallenge.Method.RECOVERY_CODE,
        code = "A1B2-C3D4-E5F6",
    ),
)
