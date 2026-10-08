package hu.urvdvy.android.secure_password_manager.ui.feature.settings

import android.graphics.Bitmap
import android.graphics.Color
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.api.twofactor.TwoFactorSettingsDto
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import hu.urvdvy.android.secure_password_manager.ui.common.CodeField
import hu.urvdvy.android.secure_password_manager.ui.common.ErrorText
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme

@Composable
fun SettingsScreen(
    snackbarHostState: SnackbarHostState,
    viewModel: SettingsViewModel = hiltViewModel(),
) {
    val email by viewModel.email.collectAsStateWithLifecycle()
    val twoFactor by viewModel.twoFactor.collectAsStateWithLifecycle()
    val dialog by viewModel.dialog.collectAsStateWithLifecycle()
    val busy by viewModel.busy.collectAsStateWithLifecycle()

    MessageEffect(viewModel, snackbarHostState)

    SettingsScreenContent(
        email = email,
        twoFactor = twoFactor,
        busy = busy,
        onLoadTwoFactor = viewModel::loadTwoFactor,
        onTotpToggle = viewModel::onTotpToggle,
        onEmailToggle = viewModel::onEmailToggle,
        onRequestRegenerate = viewModel::requestRegenerate,
    )

    when (val current = dialog) {
        null -> Unit
        is SettingsDialog.TotpEnrollment -> TotpEnrollmentDialog(
            dialog = current,
            onCodeChange = viewModel::onEnrollmentCodeChange,
            onConfirm = viewModel::confirmTotpEnrollment,
            onCopySecret = viewModel::copySecret,
            onDismiss = viewModel::dismissDialog,
        )

        is SettingsDialog.EmailEnrollment -> EmailEnrollmentDialog(
            dialog = current,
            email = email,
            onCodeChange = viewModel::onEnrollmentCodeChange,
            onConfirm = viewModel::confirmEmailEnrollment,
            onResend = viewModel::resendEnrollmentEmail,
            onDismiss = viewModel::dismissDialog,
        )

        is SettingsDialog.RecoveryCodes -> RecoveryCodesDialog(
            codes = current.codes,
            onCopy = viewModel::copySecret,
            onDone = viewModel::dismissDialog,
        )

        is SettingsDialog.ConfirmDisable -> ConfirmDialog(
            title = stringResource(
                R.string.two_factor_disable_title,
                stringResource(
                    when (val method = current.method) {
                        SecondFactorChallenge.Method.TOTP -> R.string.two_factor_totp
                        SecondFactorChallenge.Method.EMAIL -> R.string.two_factor_email
                        else -> throw IllegalArgumentException("Unsupported method: $method")
                    }
                ),
            ),
            body = stringResource(R.string.two_factor_disable_body),
            confirm = stringResource(R.string.two_factor_disable_action),
            onConfirm = { viewModel.confirmDisable(current.method) },
            onDismiss = viewModel::dismissDialog,
        )

        SettingsDialog.ConfirmRegenerate -> ConfirmDialog(
            title = stringResource(R.string.two_factor_regenerate_title),
            body = stringResource(R.string.two_factor_regenerate_body),
            confirm = stringResource(R.string.two_factor_regenerate),
            onConfirm = viewModel::confirmRegenerate,
            onDismiss = viewModel::dismissDialog,
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SettingsScreenContent(
    email: String,
    twoFactor: TwoFactorState,
    busy: Boolean,
    onLoadTwoFactor: () -> Unit,
    onTotpToggle: (Boolean) -> Unit,
    onEmailToggle: (Boolean) -> Unit,
    onRequestRegenerate: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(modifier = modifier.fillMaxSize()) {
        TopAppBar(title = { Text(stringResource(R.string.nav_settings)) })
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState()),
        ) {
            SectionHeader(stringResource(R.string.settings_profile))
            ListItem(
                headlineContent = { Text(email) },
                overlineContent = { Text(stringResource(R.string.field_email)) },
            )

            SectionHeader(stringResource(R.string.settings_two_factor))
            when (twoFactor) {
                TwoFactorState.Loading -> Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.Center,
                ) { CircularProgressIndicator() }

                is TwoFactorState.Unavailable -> ListItem(
                    headlineContent = { Text(stringResource(R.string.settings_two_factor_unavailable)) },
                    supportingContent = { Text(twoFactor.error.resolve()) },
                    trailingContent = {
                        TextButton(onClick = onLoadTwoFactor) { Text(stringResource(R.string.action_retry)) }
                    },
                )

                is TwoFactorState.Loaded -> {
                    val settings = twoFactor.settings
                    SwitchRow(
                        title = stringResource(R.string.two_factor_totp),
                        checked = settings.totp,
                        enabled = !busy,
                        onCheckedChange = onTotpToggle,
                    )
                    SwitchRow(
                        title = stringResource(R.string.two_factor_email),
                        checked = settings.email,
                        enabled = !busy,
                        onCheckedChange = onEmailToggle,
                    )
                    ListItem(
                        headlineContent = { Text(stringResource(R.string.two_factor_recovery)) },
                        supportingContent = {
                            Text(
                                if (twoFactor.anyMethod()) {
                                    pluralStringResource(
                                        R.plurals.two_factor_recovery_remaining,
                                        settings.recoveryCodesRemaining.toInt(),
                                        settings.recoveryCodesRemaining.toInt(),
                                    )
                                } else {
                                    stringResource(R.string.two_factor_recovery_unavailable)
                                }
                            )
                        },
                        trailingContent = {
                            OutlinedButton(
                                onClick = onRequestRegenerate,
                                enabled = twoFactor.anyMethod() && !busy
                            ) { Text(stringResource(R.string.two_factor_regenerate)) }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun MessageEffect(viewModel: SettingsViewModel, snackbarHostState: SnackbarHostState) =
    LocalContext.current.let { context ->
        LaunchedEffect(viewModel) {
            viewModel.messages.collect { message ->
                snackbarHostState.showSnackbar(message.resolve(context))
            }
        }
    }

@Composable
private fun SectionHeader(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 24.dp, bottom = 4.dp),
    )
}

@Composable
private fun SwitchRow(
    title: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    supporting: String? = null,
) {
    ListItem(
        modifier = Modifier.clickable(
            enabled = enabled,
            role = Role.Switch
        ) { onCheckedChange(!checked) },
        headlineContent = { Text(title) },
        supportingContent = supporting?.let { text -> { Text(text) } },
        trailingContent = { Switch(checked = checked, onCheckedChange = null, enabled = enabled) },
    )
}

@Composable
private fun ConfirmDialog(
    title: String,
    body: String,
    confirm: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(body) },
        confirmButton = { TextButton(onClick = onConfirm) { Text(confirm) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) } },
    )
}

@Composable
private fun TotpEnrollmentDialog(
    dialog: SettingsDialog.TotpEnrollment,
    onCodeChange: (String) -> Unit,
    onConfirm: () -> Unit,
    onCopySecret: (String, String) -> Unit,
    onDismiss: () -> Unit,
) {
    val qr = remember(dialog.enrollment.provisioningUri) {
        qrCode(dialog.enrollment.provisioningUri)
    }
    val secretLabel = stringResource(R.string.totp_enroll_secret)
    AlertDialog(
        onDismissRequest = { if (!dialog.inProgress) onDismiss() },
        title = { Text(stringResource(R.string.totp_enroll_title)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text(stringResource(R.string.totp_enroll_body))
                Image(
                    bitmap = qr.asImageBitmap(),
                    contentDescription = stringResource(R.string.totp_enroll_qr_description),
                    modifier = Modifier.size(200.dp),
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(secretLabel, style = MaterialTheme.typography.labelMedium)
                        Text(
                            dialog.enrollment.secret
                                .chunked(dialog.enrollment.digits / 2)
                                .joinToString(" "),
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    IconButton(
                        onClick = { onCopySecret(secretLabel, dialog.enrollment.secret) }
                    ) {
                        Icon(
                            painterResource(R.drawable.ic_content_copy),
                            contentDescription = stringResource(R.string.action_copy)
                        )
                    }
                }
                ErrorText(dialog.error)
                CodeField(
                    value = dialog.code,
                    onValueChange = onCodeChange,
                    enabled = !dialog.inProgress,
                    onDone = onConfirm,
                )
            }
        },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                enabled = dialog.code.length >= dialog.enrollment.digits && !dialog.inProgress,
            ) { Text(stringResource(R.string.enroll_confirm)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !dialog.inProgress) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@Composable
private fun EmailEnrollmentDialog(
    dialog: SettingsDialog.EmailEnrollment,
    email: String,
    onCodeChange: (String) -> Unit,
    onConfirm: () -> Unit,
    onResend: () -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
) {
    AlertDialog(
        onDismissRequest = { if (!dialog.inProgress) onDismiss() },
        title = { Text(stringResource(R.string.email_enroll_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = stringResource(R.string.email_enroll_body, email),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                ErrorText(dialog.error)
                dialog.info?.let { info ->
                    Text(
                        text = info.resolve(),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.bodyMedium,
                        textAlign = TextAlign.Center,
                        modifier = modifier.fillMaxWidth(),
                    )
                }
                CodeField(
                    value = dialog.code,
                    onValueChange = onCodeChange,
                    enabled = !dialog.inProgress,
                    onDone = onConfirm,
                )
                TextButton(
                    onClick = onResend,
                    enabled = !dialog.inProgress
                ) {
                    Text(stringResource(R.string.resend_code))
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                enabled = dialog.code.length == 6 && !dialog.inProgress
            ) {
                Text(stringResource(R.string.enroll_confirm))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !dialog.inProgress) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@Composable
private fun RecoveryCodesDialog(
    codes: List<String>,
    onCopy: (String, String) -> Unit,
    onDone: () -> Unit,
) {
    val label = stringResource(R.string.recovery_codes_clipboard_label)
    AlertDialog(
        onDismissRequest = {},
        title = { Text(stringResource(R.string.recovery_codes_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(stringResource(R.string.recovery_codes_body))
                codes.chunked(2).forEach { pair ->
                    Row(modifier = Modifier.fillMaxWidth()) {
                        pair.forEach { code ->
                            Text(
                                text = code,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodyLarge,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
                TextButton(onClick = { onCopy(label, codes.joinToString("\n")) }) {
                    Icon(painterResource(R.drawable.ic_content_copy), contentDescription = null)
                    Text(
                        stringResource(R.string.recovery_codes_copy),
                        modifier = Modifier.padding(start = 8.dp)
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDone) { Text(stringResource(R.string.recovery_codes_done)) }
        },
    )
}

private fun qrCode(content: String, size: Int = 512): Bitmap {
    val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, size, size)
    val pixels = IntArray(size * size) { index ->
        if (matrix[index % size, index / size]) Color.BLACK else Color.WHITE
    }
    return Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
}

@Composable
private fun PreviewSettingsScreen(
    twoFactor: TwoFactorState = TwoFactorState.Loaded(
        TwoFactorSettingsDto(
            totp = true,
            email = false,
            recovery = true,
            recoveryCodesRemaining = 8
        )
    ),
    busy: Boolean = false,
) {
    SecurePasswordManagerTheme(dynamicColor = false) {
        SettingsScreenContent(
            email = "preview@example.com",
            twoFactor = twoFactor,
            busy = busy,
            onLoadTwoFactor = {},
            onTotpToggle = {},
            onEmailToggle = {},
            onRequestRegenerate = {},
        )
    }
}

@Preview(name = "Loading", group = "Settings - Two-factor", showBackground = true)
@Composable
private fun SettingsTwoFactorLoadingPreview() =
    PreviewSettingsScreen(twoFactor = TwoFactorState.Loading)

@Preview(name = "Unavailable", group = "Settings - Two-factor", showBackground = true)
@Composable
private fun SettingsTwoFactorUnavailablePreview() = PreviewSettingsScreen(
    twoFactor = TwoFactorState.Unavailable(UiText.Resource(R.string.error_offline))
)

@Preview(name = "All methods off", group = "Settings - Two-factor", showBackground = true)
@Composable
private fun SettingsTwoFactorAllMethodsOffPreview() = PreviewSettingsScreen(
    twoFactor = TwoFactorState.Loaded(TwoFactorSettingsDto())
)

@Preview(name = "On", group = "Settings - Two-factor", showBackground = true)
@Composable
private fun SettingsTwoFactorTwoFactorOnPreview() = PreviewSettingsScreen()

@Preview(name = "In progress", group = "Settings - Two-factor", showBackground = true)
@Composable
private fun SettingsInProgressPreview() =
    PreviewSettingsScreen(busy = true)
