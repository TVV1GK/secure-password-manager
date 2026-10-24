package hu.urvdvy.android.secure_password_manager.ui.feature.vault.item.editor

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.crypto.PasswordGenerator
import hu.urvdvy.android.secure_password_manager.ui.common.ErrorText
import hu.urvdvy.android.secure_password_manager.ui.common.PasswordField
import hu.urvdvy.android.secure_password_manager.ui.common.UiText
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme
import kotlin.math.roundToInt

@Composable
fun ItemEditorScreen(
    snackbarHostState: SnackbarHostState,
    onSaved: () -> Unit,
    onBack: (() -> Unit)?,
    viewModel: ItemEditorViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val generator by viewModel.generator.collectAsStateWithLifecycle()
    val resources = LocalResources.current

    LaunchedEffect(viewModel) {
        viewModel.saved.collect {
            onSaved()
            snackbarHostState.showSnackbar(resources.getString(R.string.editor_saved))
        }
    }

    ItemEditorScreenContent(
        state = state,
        generator = generator,
        isEditing = viewModel.itemId != null,
        onBack = onBack,
        onSave = viewModel::save,
        onNameChange = viewModel::onNameChange,
        onUsernameChange = viewModel::onUsernameChange,
        onPasswordChange = viewModel::onPasswordChange,
        onUrlChange = viewModel::onUrlChange,
        onAddUrl = viewModel::addUrl,
        onRemoveUrl = viewModel::removeUrl,
        onTotpChange = viewModel::onTotpChange,
        onOpenGenerator = viewModel::openGenerator,
        onGeneratorLengthChange = viewModel::onGeneratorLengthChange,
        onGeneratorSpecialChange = viewModel::onGeneratorSpecialChange,
        onRegenerate = viewModel::regenerate,
        onUseGeneratedPassword = viewModel::useGeneratedPassword,
        onDismissGenerator = viewModel::dismissGenerator,
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ItemEditorScreenContent(
    modifier: Modifier = Modifier,
    state: ItemEditorUiState,
    generator: GeneratorUiState?,
    isEditing: Boolean,
    onBack: (() -> Unit)?,
    onSave: () -> Unit,
    onNameChange: (String) -> Unit,
    onUsernameChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onUrlChange: (Int, String) -> Unit,
    onAddUrl: () -> Unit,
    onRemoveUrl: (Int) -> Unit,
    onTotpChange: (String) -> Unit,
    onOpenGenerator: () -> Unit,
    onGeneratorLengthChange: (Int) -> Unit,
    onGeneratorSpecialChange: (Boolean) -> Unit,
    onRegenerate: () -> Unit,
    onUseGeneratedPassword: () -> Unit,
    onDismissGenerator: () -> Unit,
) {
    Column(modifier = modifier.fillMaxSize()) {
        TopAppBar(
            title = {
                Text(stringResource(if (isEditing) R.string.editor_edit_title else R.string.editor_add_title))
            },
            navigationIcon = {
                if (onBack != null) {
                    IconButton(onClick = onBack) {
                        Icon(
                            painterResource(R.drawable.ic_arrow_back),
                            contentDescription = stringResource(R.string.action_back)
                        )
                    }
                }
            },
            actions = {
                TextButton(onClick = onSave, enabled = !state.saving && !state.missing) {
                    Text(stringResource(R.string.action_save))
                }
            },
        )

        if (state.missing) {
            ErrorText(
                UiText.Resource(R.string.detail_not_found),
                modifier = Modifier.padding(24.dp),
            )
            return@Column
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ErrorText(state.error)

            val nameError = state.showValidation && !state.nameValid
            OutlinedTextField(
                value = state.name,
                onValueChange = onNameChange,
                label = { Text(stringResource(R.string.field_name) + " *") },
                singleLine = true,
                isError = nameError,
                supportingText = if (nameError) {
                    { Text(stringResource(R.string.editor_name_required)) }
                } else {
                    null
                },
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = state.username,
                onValueChange = onUsernameChange,
                label = { Text(stringResource(R.string.field_username)) },
                singleLine = true,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Email,
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Next,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
            PasswordField(
                value = state.password,
                onValueChange = onPasswordChange,
                label = stringResource(R.string.field_password),
                imeAction = ImeAction.Next,
            )
            TextButton(onClick = onOpenGenerator) {
                Icon(painterResource(R.drawable.ic_refresh), contentDescription = null)
                Text(
                    stringResource(R.string.editor_generate),
                    modifier = Modifier.padding(start = 8.dp)
                )
            }

            Text(
                stringResource(R.string.editor_websites),
                style = MaterialTheme.typography.titleSmall
            )
            state.urls.forEachIndexed { index, url ->
                OutlinedTextField(
                    value = url,
                    onValueChange = { value -> onUrlChange(index, value) },
                    label = { Text(stringResource(R.string.field_url)) },
                    placeholder = { Text("https://") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Uri,
                        autoCorrectEnabled = false,
                        imeAction = ImeAction.Next,
                    ),
                    trailingIcon = {
                        if (state.urls.size > 1 || url.isNotEmpty()) {
                            IconButton(onClick = { onRemoveUrl(index) }) {
                                Icon(
                                    painterResource(R.drawable.ic_close),
                                    contentDescription = stringResource(R.string.editor_remove_url),
                                )
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            TextButton(onClick = onAddUrl) {
                Icon(painterResource(R.drawable.ic_add), contentDescription = null)
                Text(
                    stringResource(R.string.editor_add_url),
                    modifier = Modifier.padding(start = 8.dp)
                )
            }

            val totpError = state.showValidation && !state.totpValid
            OutlinedTextField(
                value = state.totp,
                onValueChange = onTotpChange,
                label = { Text(stringResource(R.string.field_totp)) },
                singleLine = true,
                isError = totpError,
                supportingText =
                    if (totpError) {
                        { Text(stringResource(R.string.editor_totp_invalid)) }
                    } else {
                        null
                    },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    autoCorrectEnabled = false,
                    imeAction = ImeAction.Done,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    generator?.let { settings ->
        PasswordGeneratorDialog(
            settings = settings,
            onLengthChange = onGeneratorLengthChange,
            onSpecialChange = onGeneratorSpecialChange,
            onRegenerate = onRegenerate,
            onUse = onUseGeneratedPassword,
            onDismiss = onDismissGenerator,
        )
    }
}

@Composable
private fun PasswordGeneratorDialog(
    settings: GeneratorUiState,
    onLengthChange: (Int) -> Unit,
    onSpecialChange: (Boolean) -> Unit,
    onRegenerate: () -> Unit,
    onUse: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.generator_title)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        text = settings.preview,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodyLarge,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(onClick = onRegenerate) {
                        Icon(
                            painterResource(R.drawable.ic_refresh),
                            contentDescription = stringResource(R.string.generator_regenerate)
                        )
                    }
                }
                Text(stringResource(R.string.generator_length, settings.length))
                Slider(
                    value = settings.length.toFloat(),
                    onValueChange = { value -> onLengthChange(value.roundToInt()) },
                    valueRange = PasswordGenerator.MIN_LENGTH.toFloat()..PasswordGenerator.MAX_LENGTH.toFloat(),
                    steps = PasswordGenerator.MAX_LENGTH - PasswordGenerator.MIN_LENGTH - 1,
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(R.string.generator_special), modifier = Modifier.weight(1f))
                    Switch(
                        checked = settings.includeSpecialCharacters,
                        onCheckedChange = onSpecialChange
                    )
                }
            }
        },
        confirmButton = { TextButton(onClick = onUse) { Text(stringResource(R.string.generator_use)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) } },
    )
}

private val previewEditorState = ItemEditorUiState(
    name = "Test item",
    username = "preview@example.com",
    password = "Test . Password . 123",
    urls = listOf("https://test.item.com"),
    totp = "ABCDEFGHIJKLMNOP",
)

@Composable
private fun PreviewThemed(content: @Composable () -> Unit) {
    SecurePasswordManagerTheme(dynamicColor = false) { content() }
}

@Composable
private fun PreviewItemEditorScreen(
    state: ItemEditorUiState = previewEditorState,
    generator: GeneratorUiState? = null,
    isEditing: Boolean = state.name.isNotBlank(),
) {
    PreviewThemed {
        ItemEditorScreenContent(
            state = state,
            generator = generator,
            isEditing = isEditing,
            onBack = if (isEditing) {
                {}
            } else {
                null
            },
            onSave = {},
            onNameChange = {},
            onUsernameChange = {},
            onPasswordChange = {},
            onUrlChange = { _, _ -> },
            onAddUrl = {},
            onRemoveUrl = {},
            onTotpChange = {},
            onOpenGenerator = {},
            onGeneratorLengthChange = {},
            onGeneratorSpecialChange = {},
            onRegenerate = {},
            onUseGeneratedPassword = {},
            onDismissGenerator = {},
        )
    }
}

@Preview(name = "New item", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorNewItemPreview() = PreviewItemEditorScreen(
    state = ItemEditorUiState(),
    isEditing = false,
)

@Preview(name = "Edit item", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorEditItemPreview() = PreviewItemEditorScreen()

@Preview(name = "Validation errors", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorValidationErrorsPreview() = PreviewItemEditorScreen(
    state = previewEditorState.copy(name = "", totp = "0189", showValidation = true),
)

@Preview(name = "Save error", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorSaveErrorPreview() = PreviewItemEditorScreen(
    state = previewEditorState.copy(error = UiText.Resource(R.string.error_offline)),
)

@Preview(name = "Saving", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorSavingPreview() = PreviewItemEditorScreen(
    state = previewEditorState.copy(saving = true),
)

@Preview(name = "Missing item", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorMissingItemPreview() = PreviewItemEditorScreen(
    state = ItemEditorUiState(missing = true),
)

@Preview(name = "Multiple websites", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorMultipleWebsitesPreview() = PreviewItemEditorScreen(
    state = previewEditorState.copy(
        urls = listOf(
            "https://test.item.com",
            "https://test.item.com/settings",
            "https://test.item.com/profile",
            "",
        )
    ),
)

@Preview(name = "Long values", group = "Item editor", showBackground = true)
@Composable
private fun ItemEditorLongValuesPreview() = PreviewItemEditorScreen(
    state = previewEditorState.copy(
        name = "A very long service name that does not fit on a single line",
        username = "a.very.long.username@a.very.long.domain.com",
        urls = listOf(
            "https://a.very.long.url.example.com/with/a/lot/of/segments/and/query?param1=value1&param2=value2",
        ),
    ),
)

@Preview(name = "Dialog", group = "Item editor - Password generator", showBackground = true)
@Composable
private fun ItemEditorPasswordGeneratorDialogPreview() = PreviewThemed {
    PreviewItemEditorScreen()
    PasswordGeneratorDialog(
        settings = GeneratorUiState(
            length = PasswordGenerator.DEFAULT_LENGTH,
            includeSpecialCharacters = true,
            preview = "!aBcD._1234!",
        ),
        onLengthChange = {},
        onSpecialChange = {},
        onRegenerate = {},
        onUse = {},
        onDismiss = {},
    )
}

@Preview(
    name = "At maximum length",
    group = "Item editor - Password generator",
    showBackground = true
)
@Composable
private fun ItemEditorPasswordGeneratorAtMaximumLengthPreview() = PreviewThemed {
    PreviewItemEditorScreen()
    PasswordGeneratorDialog(
        settings = GeneratorUiState(
            length = PasswordGenerator.MAX_LENGTH,
            includeSpecialCharacters = true,
            preview = "aBcD._1234!aBcD._1234!aBcD._1234",
        ),
        onLengthChange = {},
        onSpecialChange = {},
        onRegenerate = {},
        onUse = {},
        onDismiss = {},
    )
}
