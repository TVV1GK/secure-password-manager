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
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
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
import hu.urvdvy.android.secure_password_manager.api.twofactor.TotpEnrollmentResponse
import hu.urvdvy.android.secure_password_manager.api.twofactor.TwoFactorSettingsDto
import hu.urvdvy.android.secure_password_manager.core.preference.AutoLockTimeout
import hu.urvdvy.android.secure_password_manager.core.preference.Language
import hu.urvdvy.android.secure_password_manager.core.preference.ThemeMode
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import hu.urvdvy.android.secure_password_manager.ui.common.CodeField
import hu.urvdvy.android.secure_password_manager.ui.common.ErrorText
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.common.rememberBiometricPromptLauncher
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
    val biometricEnabled by viewModel.biometricEnabled.collectAsStateWithLifecycle()
    val autoLock by viewModel.autoLockTimeout.collectAsStateWithLifecycle()
    val language by viewModel.language.collectAsStateWithLifecycle()
    val themeMode by viewModel.themeMode.collectAsStateWithLifecycle()
    val pendingChanges by viewModel.pendingChanges.collectAsStateWithLifecycle()

    MessageEffect(viewModel, snackbarHostState)

    val launcher = rememberBiometricPromptLauncher()
    val promptTitle = stringResource(R.string.biometric_enable_title)
    val promptSubtitle = stringResource(R.string.biometric_enable_subtitle)
    val promptNegative = stringResource(R.string.action_cancel)

    SettingsScreenContent(
        email = email,
        twoFactor = twoFactor,
        busy = busy,
        biometricAvailable = viewModel.biometricAvailable,
        biometricEnabled = biometricEnabled,
        autoLockTimeout = autoLock,
        language = language,
        themeMode = themeMode,
        onLoadTwoFactor = viewModel::loadTwoFactor,
        onTotpToggle = viewModel::onTotpToggle,
        onEmailToggle = viewModel::onEmailToggle,
        onRequestRegenerate = viewModel::requestRegenerate,
        onBiometricToggle = { enable ->
            if (enable) {
                viewModel.biometricEnrollmentCipher()?.let { cipher ->
                    launcher.authenticate(
                        promptTitle,
                        promptSubtitle,
                        promptNegative,
                        cipher,
                        onSuccess = viewModel::completeBiometricEnrollment,
                    )
                }
            } else {
                viewModel.disableBiometrics()
            }
        },
        onShowDialog = viewModel::showDialog,
        onLockNow = viewModel::lockNow,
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

        SettingsDialog.ChooseAutoLock -> ChoiceDialog(
            title = stringResource(R.string.settings_auto_lock),
            options = AutoLockTimeout.entries,
            selected = autoLock,
            label = { option ->
                pluralStringResource(
                    R.plurals.auto_lock_minutes,
                    option.minutes,
                    option.minutes
                )
            },
            onSelect = viewModel::setAutoLockTimeout,
            onDismiss = viewModel::dismissDialog,
        )

        SettingsDialog.ChooseLanguage -> ChoiceDialog(
            title = stringResource(R.string.settings_language),
            options = Language.entries,
            selected = language,
            label = { option -> stringResource(option.label()) },
            onSelect = viewModel::setLanguage,
            onDismiss = viewModel::dismissDialog,
        )

        SettingsDialog.ChooseTheme -> ChoiceDialog(
            title = stringResource(R.string.settings_theme),
            options = ThemeMode.entries,
            selected = themeMode,
            label = { option -> stringResource(option.label()) },
            onSelect = viewModel::setThemeMode,
            onDismiss = viewModel::dismissDialog,
        )

        SettingsDialog.ConfirmLogout -> ConfirmDialog(
            title = stringResource(R.string.settings_logout_title),
            body = if (pendingChanges > 0) {
                pluralStringResource(
                    R.plurals.settings_logout_pending,
                    pendingChanges,
                    pendingChanges
                )
            } else {
                null
            },
            confirm = stringResource(R.string.action_logout),
            onConfirm = viewModel::logout,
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
    biometricAvailable: Boolean,
    biometricEnabled: Boolean,
    autoLockTimeout: AutoLockTimeout,
    language: Language,
    themeMode: ThemeMode,
    onLoadTwoFactor: () -> Unit,
    onTotpToggle: (Boolean) -> Unit,
    onEmailToggle: (Boolean) -> Unit,
    onRequestRegenerate: () -> Unit,
    onBiometricToggle: (Boolean) -> Unit,
    onShowDialog: (SettingsDialog) -> Unit,
    onLockNow: () -> Unit,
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
                        supporting = if (settings.mailingEnabled) null else stringResource(R.string.two_factor_email_unavailable),
                        checked = settings.email,
                        enabled = !busy && (settings.mailingEnabled || settings.email),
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

            SectionHeader(stringResource(R.string.settings_security))
            SwitchRow(
                title = stringResource(R.string.settings_biometric),
                supporting = if (biometricAvailable) null else stringResource(R.string.settings_biometric_unavailable),
                checked = biometricEnabled,
                enabled = biometricAvailable || biometricEnabled,
                onCheckedChange = onBiometricToggle,
            )
            ChoiceRow(
                title = stringResource(R.string.settings_auto_lock),
                value = pluralStringResource(
                    R.plurals.auto_lock_minutes,
                    autoLockTimeout.minutes,
                    autoLockTimeout.minutes
                ),
                onClick = { onShowDialog(SettingsDialog.ChooseAutoLock) },
            )
            ListItem(
                modifier = Modifier.clickable(onClick = onLockNow),
                leadingContent = {
                    Icon(
                        painterResource(R.drawable.ic_lock),
                        contentDescription = null
                    )
                },
                headlineContent = { Text(stringResource(R.string.settings_lock_now)) },
            )

            SectionHeader(stringResource(R.string.settings_appearance))
            ChoiceRow(
                title = stringResource(R.string.settings_language),
                value = stringResource(language.label()),
                onClick = { onShowDialog(SettingsDialog.ChooseLanguage) },
            )
            ChoiceRow(
                title = stringResource(R.string.settings_theme),
                value = stringResource(themeMode.label()),
                onClick = { onShowDialog(SettingsDialog.ChooseTheme) },
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))
            ListItem(
                modifier = Modifier.clickable(enabled = !busy) {
                    onShowDialog(SettingsDialog.ConfirmLogout)
                },
                leadingContent = {
                    Icon(
                        painterResource(R.drawable.ic_logout),
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error
                    )
                },
                headlineContent = {
                    Text(
                        stringResource(R.string.action_logout),
                        color = MaterialTheme.colorScheme.error
                    )
                },
            )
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
        modifier = Modifier.toggleable(
            value = checked,
            enabled = enabled,
            role = Role.Switch,
            onValueChange = onCheckedChange,
        ),
        headlineContent = { Text(title) },
        supportingContent = supporting?.let { text -> { Text(text) } },
        trailingContent = { Switch(checked = checked, onCheckedChange = null, enabled = enabled) },
    )
}

@Composable
private fun ChoiceRow(title: String, value: String, onClick: () -> Unit) {
    ListItem(
        modifier = Modifier.clickable(onClick = onClick),
        headlineContent = { Text(title) },
        supportingContent = { Text(value) },
    )
}

@Composable
private fun <T> ChoiceDialog(
    title: String,
    options: List<T>,
    selected: T,
    label: @Composable (T) -> String,
    onSelect: (T) -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column {
                options.forEach { option ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .selectable(
                                selected = option == selected,
                                role = Role.RadioButton
                            ) { onSelect(option) }
                            .padding(vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        RadioButton(selected = option == selected, onClick = null)
                        Text(label(option), modifier = Modifier.padding(start = 16.dp))
                    }
                }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) } },
    )
}

@Composable
private fun ConfirmDialog(
    title: String,
    body: String? = null,
    confirm: String,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { body?.let { b -> Text(b) } },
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
                            dialog.enrollment.secret,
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
                if (dialog.token != null) {
                    Text(
                        text = stringResource(R.string.email_enroll_body, email),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        textAlign = TextAlign.Center,
                    )
                }
                ErrorText(dialog.error)
                if (dialog.token != null) {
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
            }
        },
        confirmButton = {
            if (dialog.token != null) {
                TextButton(
                    onClick = onConfirm,
                    enabled = dialog.code.length == 6 && !dialog.inProgress
                ) {
                    Text(stringResource(R.string.enroll_confirm))
                }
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

private fun Language.label(): Int = when (this) {
    Language.SYSTEM -> R.string.language_system
    Language.ENGLISH -> R.string.language_english
    Language.HUNGARIAN -> R.string.language_hungarian
}

private fun ThemeMode.label(): Int = when (this) {
    ThemeMode.SYSTEM -> R.string.theme_system
    ThemeMode.LIGHT -> R.string.theme_light
    ThemeMode.DARK -> R.string.theme_dark
}

@Composable
private fun PreviewThemed(content: @Composable () -> Unit) {
    SecurePasswordManagerTheme(dynamicColor = false) { content() }
}

@Composable
private fun PreviewSettingsScreen(
    twoFactor: TwoFactorState = TwoFactorState.Loaded(
        TwoFactorSettingsDto(
            totp = true,
            email = true,
            mailingEnabled = true,
            recovery = true,
            recoveryCodesRemaining = 8,
        )
    ),
    busy: Boolean = false,
    biometricAvailable: Boolean = true,
    biometricEnabled: Boolean = false,
    autoLockTimeout: AutoLockTimeout = AutoLockTimeout.DEFAULT,
    language: Language = Language.SYSTEM,
    themeMode: ThemeMode = ThemeMode.SYSTEM,
) {
    PreviewThemed {
        SettingsScreenContent(
            email = "preview@example.com",
            twoFactor = twoFactor,
            busy = busy,
            biometricAvailable = biometricAvailable,
            biometricEnabled = biometricEnabled,
            autoLockTimeout = autoLockTimeout,
            language = language,
            themeMode = themeMode,
            onLoadTwoFactor = {},
            onTotpToggle = {},
            onEmailToggle = {},
            onRequestRegenerate = {},
            onBiometricToggle = {},
            onShowDialog = {},
            onLockNow = {},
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
    twoFactor = TwoFactorState.Loaded(
        TwoFactorSettingsDto(
            totp = false,
            email = false,
            mailingEnabled = true,
            recovery = false,
            recoveryCodesRemaining = 0,
        )
    )
)

@Preview(name = "On", group = "Settings - Two-factor", showBackground = true)
@Composable
private fun SettingsTwoFactorTwoFactorOnPreview() = PreviewSettingsScreen()

@Preview(
    name = "Mailing and email disabled",
    group = "Settings - Two-factor",
    showBackground = true
)
@Composable
private fun SettingsTwoFactorMailingAndEmailDisabledPreview() = PreviewSettingsScreen(
    twoFactor = TwoFactorState.Loaded(
        TwoFactorSettingsDto(
            totp = true,
            email = false,
            mailingEnabled = false,
            recovery = true,
            recoveryCodesRemaining = 8,
        )
    )
)

@Preview(
    name = "Mailing disabled and email enabled",
    group = "Settings - Two-factor",
    showBackground = true
)
@Composable
private fun SettingsTwoFactorMailingDisabledAndEmailEnabledPreview() =
    PreviewSettingsScreen(
        twoFactor = TwoFactorState.Loaded(
            TwoFactorSettingsDto(
                totp = false,
                email = true,
                mailingEnabled = false,
                recovery = false,
                recoveryCodesRemaining = 0,
            )
        )
    )

@Preview(name = "In progress", group = "Settings - Two-factor", showBackground = true)
@Composable
private fun SettingsInProgressPreview() = PreviewSettingsScreen(busy = true)

@Preview(name = "On", group = "Settings - Biometric", showBackground = true)
@Composable
private fun SettingsBiometricOnPreview() = PreviewSettingsScreen(biometricEnabled = true)

@Preview(name = "Unavailable", group = "Settings - Biometric", showBackground = true)
@Composable
private fun SettingsBiometricUnavailablePreview() =
    PreviewSettingsScreen(biometricAvailable = false)

private val previewTotpEnrollment = TotpEnrollmentResponse(
    secret = "ABCDEFGHIJKLMNOP",
    provisioningUri = "otpauth://totp/Secure%20Password%20Manager:preview@example.com" +
            "?secret=ABCDEFGHIJKLMNOP&issuer=Secure%20Password%20Manager&algorithm=SHA1&digits=6&period=30",
)

private val previewRecoveryCodes = listOf(
    "ABCD0000",
    "ABCD0001",
    "ABCD0002",
    "ABCD0003",
    "ABCD0004",
    "ABCD0005",
    "ABCD0006",
    "ABCD0007",
    "ABCD0008",
    "ABCD0009",
)

@Preview(
    name = "Two-factor disable",
    group = "Settings - Confirmation dialog",
    showBackground = true
)
@Composable
private fun SettingsConfirmationDialogTwoFactorDisableBodyPreview() = PreviewThemed {
    PreviewSettingsScreen()
    ConfirmDialog(
        title = stringResource(
            R.string.two_factor_disable_title,
            stringResource(R.string.two_factor_totp),
        ),
        body = stringResource(R.string.two_factor_disable_body),
        confirm = stringResource(R.string.two_factor_disable_action),
        onConfirm = {},
        onDismiss = {},
    )
}

@Preview(name = "Logout", group = "Settings - Confirmation dialog", showBackground = true)
@Composable
private fun SettingsConfirmationDialogLogoutPreview() = PreviewThemed {
    PreviewSettingsScreen()
    ConfirmDialog(
        title = stringResource(R.string.settings_logout_title),
        confirm = stringResource(R.string.action_logout),
        onConfirm = {},
        onDismiss = {},
    )
}

@Preview(name = "Auto lock", group = "Settings - Choice dialog", showBackground = true)
@Composable
private fun SettingsChoiceDialogAutoLockPreview() = PreviewThemed {
    PreviewSettingsScreen()
    ChoiceDialog(
        title = stringResource(R.string.settings_auto_lock),
        options = AutoLockTimeout.entries,
        selected = AutoLockTimeout.DEFAULT,
        label = { option ->
            pluralStringResource(R.plurals.auto_lock_minutes, option.minutes, option.minutes)
        },
        onSelect = {},
        onDismiss = {},
    )
}

@Preview(name = "Language", group = "Settings - Choice dialog", showBackground = true)
@Composable
private fun SettingsChoiceDialogLanguagePreview() = PreviewThemed {
    PreviewSettingsScreen()
    ChoiceDialog(
        title = stringResource(R.string.settings_language),
        options = Language.entries,
        selected = Language.SYSTEM,
        label = { option -> stringResource(option.label()) },
        onSelect = {},
        onDismiss = {},
    )
}

@Preview(name = "Theme", group = "Settings - Choice dialog", showBackground = true)
@Composable
private fun SettingsChoiceDialogThemePreview() = PreviewThemed {
    PreviewSettingsScreen()
    ChoiceDialog(
        title = stringResource(R.string.settings_theme),
        options = ThemeMode.entries,
        selected = ThemeMode.SYSTEM,
        label = { option -> stringResource(option.label()) },
        onSelect = {},
        onDismiss = {},
    )
}

@Preview(name = "Empty", group = "Settings - TOTP enrollment", showBackground = true)
@Composable
private fun SettingsTotpEnrollmentEmptyPreview() = PreviewThemed {
    PreviewSettingsScreen()
    TotpEnrollmentDialog(
        dialog = SettingsDialog.TotpEnrollment(enrollment = previewTotpEnrollment),
        onCodeChange = {},
        onConfirm = {},
        onCopySecret = { _, _ -> },
        onDismiss = {},
    )
}

@Preview(name = "Filled", group = "Settings - TOTP enrollment", showBackground = true)
@Composable
private fun SettingsTotpEnrollmentFilledPreview() = PreviewThemed {
    PreviewSettingsScreen()
    TotpEnrollmentDialog(
        dialog = SettingsDialog.TotpEnrollment(enrollment = previewTotpEnrollment, code = "123456"),
        onCodeChange = {},
        onConfirm = {},
        onCopySecret = { _, _ -> },
        onDismiss = {},
    )
}

@Preview(name = "Error", group = "Settings - TOTP enrollment", showBackground = true)
@Composable
private fun SettingsTotpEnrollmentErrorPreview() = PreviewThemed {
    PreviewSettingsScreen()
    TotpEnrollmentDialog(
        dialog = SettingsDialog.TotpEnrollment(
            enrollment = previewTotpEnrollment,
            code = "123456",
            error = UiText.Resource(R.string.error_generic),
        ),
        onCodeChange = {},
        onConfirm = {},
        onCopySecret = { _, _ -> },
        onDismiss = {},
    )
}

@Preview(name = "In progress", group = "Settings - TOTP enrollment", showBackground = true)
@Composable
private fun SettingsTotpEnrollmentInProgressPreview() = PreviewThemed {
    PreviewSettingsScreen()
    TotpEnrollmentDialog(
        dialog = SettingsDialog.TotpEnrollment(
            enrollment = previewTotpEnrollment,
            code = "123456",
            inProgress = true,
        ),
        onCodeChange = {},
        onConfirm = {},
        onCopySecret = { _, _ -> },
        onDismiss = {},
    )
}

@Preview(name = "Empty", group = "Settings - Email enrollment", showBackground = true)
@Composable
private fun SettingsEmailEnrollmentEmptyPreview() = PreviewThemed {
    PreviewSettingsScreen()
    EmailEnrollmentDialog(
        dialog = SettingsDialog.EmailEnrollment(token = "preview-token"),
        email = "preview@example.com",
        onCodeChange = {},
        onConfirm = {},
        onResend = {},
        onDismiss = {},
    )
}

@Preview(name = "Code resent", group = "Settings - Email enrollment", showBackground = true)
@Composable
private fun SettingsEmailEnrollmentCodeResentPreview() = PreviewThemed {
    PreviewSettingsScreen()
    EmailEnrollmentDialog(
        dialog = SettingsDialog.EmailEnrollment(
            token = "preview-token",
            code = "1234",
            info = UiText.Resource(R.string.code_sent, "preview@example.com"),
        ),
        email = "preview@example.com",
        onCodeChange = {},
        onConfirm = {},
        onResend = {},
        onDismiss = {},
    )
}

@Preview(name = "Error", group = "Settings - Email enrollment", showBackground = true)
@Composable
private fun SettingsEmailEnrollmentErrorPreview() = PreviewThemed {
    PreviewSettingsScreen()
    EmailEnrollmentDialog(
        dialog = SettingsDialog.EmailEnrollment(
            token = "preview-token",
            code = "1234",
            error = UiText.Resource(R.string.error_offline),
        ),
        email = "preview@example.com",
        onCodeChange = {},
        onConfirm = {},
        onResend = {},
        onDismiss = {},
    )
}

@Preview(name = "In progress", group = "Settings - Email enrollment", showBackground = true)
@Composable
private fun SettingsEmailEnrollmentInProgressPreview() = PreviewThemed {
    PreviewSettingsScreen()
    EmailEnrollmentDialog(
        dialog = SettingsDialog.EmailEnrollment(
            token = "preview-token",
            code = "123456",
            inProgress = true,
        ),
        email = "preview@example.com",
        onCodeChange = {},
        onConfirm = {},
        onResend = {},
        onDismiss = {},
    )
}

@Preview(name = "Token rejected", group = "Settings - Email enrollment", showBackground = true)
@Composable
private fun SettingsEmailEnrollmentTokenRejectedPreview() = PreviewThemed {
    PreviewSettingsScreen()
    EmailEnrollmentDialog(
        dialog = SettingsDialog.EmailEnrollment(
            token = null,
            error = UiText.Resource(R.string.error_offline),
        ),
        email = "preview@example.com",
        onCodeChange = {},
        onConfirm = {},
        onResend = {},
        onDismiss = {},
    )
}

@Preview(name = "Even code count", group = "Settings - Recovery codes", showBackground = true)
@Composable
private fun SettingsRecoveryCodesEvenCodeCountPreview() = PreviewThemed {
    PreviewSettingsScreen()
    RecoveryCodesDialog(
        codes = previewRecoveryCodes,
        onCopy = { _, _ -> },
        onDone = {},
    )
}

@Preview(name = "Odd code count", group = "Settings - Recovery codes", showBackground = true)
@Composable
private fun SettingsRecoveryCodesOddCodeCountPreview() = PreviewThemed {
    PreviewSettingsScreen()
    RecoveryCodesDialog(
        codes = previewRecoveryCodes.take(3),
        onCopy = { _, _ -> },
        onDone = {},
    )
}
