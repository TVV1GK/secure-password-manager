package hu.urvdvy.android.secure_password_manager.ui.feature.vault.item.detail

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalResources
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.api.vault.VaultItem
import hu.urvdvy.android.secure_password_manager.api.vault.VaultItemContent
import hu.urvdvy.android.secure_password_manager.core.crypto.TotpParameters
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import kotlin.time.Duration.Companion.milliseconds

@Composable
fun ItemDetailScreen(
    snackbarHostState: SnackbarHostState,
    onBack: () -> Unit,
    onEdit: (String) -> Unit,
    viewModel: ItemDetailViewModel = hiltViewModel(),
) {
    val item by viewModel.item.collectAsStateWithLifecycle()
    val resources = LocalResources.current
    val scope = rememberCoroutineScope()

    val copy: (String, String, Boolean) -> Unit = { label, value, sensitive ->
        viewModel.copy(label, value, sensitive)
        scope.launch {
            snackbarHostState.showSnackbar(
                resources.getString(
                    R.string.action_copied,
                    label
                )
            )
        }
    }

    ItemDetailScreenContent(
        item = item,
        onBack = onBack,
        onEdit = onEdit,
        onCopy = copy,
        onDelete = { viewModel.delete(onDeleted = onBack) },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ItemDetailScreenContent(
    item: VaultItem?,
    onBack: () -> Unit,
    onEdit: (String) -> Unit,
    onCopy: (String, String, Boolean) -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    var confirmDelete by remember { mutableStateOf(false) }

    Column(modifier = modifier.fillMaxSize()) {
        TopAppBar(
            title = {
                Text(
                    item?.content?.name.orEmpty(),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            },
            navigationIcon = {
                IconButton(onClick = onBack) {
                    Icon(
                        painterResource(R.drawable.ic_arrow_back),
                        contentDescription = stringResource(R.string.action_back)
                    )
                }
            },
            actions = {
                item?.let { current ->
                    IconButton(onClick = { onEdit(current.id) }) {
                        Icon(
                            painterResource(R.drawable.ic_edit),
                            contentDescription = stringResource(R.string.action_edit)
                        )
                    }
                    IconButton(onClick = { confirmDelete = true }) {
                        Icon(
                            painterResource(R.drawable.ic_delete),
                            contentDescription = stringResource(R.string.action_remove)
                        )
                    }
                }
            },
        )

        if (item == null) {
            Text(stringResource(R.string.detail_not_found), modifier = Modifier.padding(24.dp))
            return@Column
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            val usernameLabel = stringResource(R.string.detail_username)
            val passwordLabel = stringResource(R.string.detail_password)
            val totpLabel = stringResource(R.string.detail_totp)

            if (item.content.username.isNotBlank()) {
                FieldCard(label = usernameLabel, value = item.content.username, onCopy = {
                    onCopy(usernameLabel, item.content.username, false)
                })
            }
            if (item.content.password.isNotEmpty()) {
                var revealed by rememberSaveable { mutableStateOf(false) }
                FieldCard(
                    label = passwordLabel,
                    value = if (revealed) item.content.password else MASK,
                    monospace = revealed,
                    onCopy = { onCopy(passwordLabel, item.content.password, true) },
                    extraAction = {
                        IconButton(onClick = { revealed = !revealed }) {
                            Icon(
                                painterResource(if (revealed) R.drawable.ic_visibility_off else R.drawable.ic_visibility),
                                contentDescription = stringResource(
                                    if (revealed) R.string.action_hide_password else R.string.action_show_password
                                ),
                            )
                        }
                    },
                )
            }
            item.content.totp?.let(TotpParameters::parse)?.let { totp ->
                TotpCard(
                    label = totpLabel,
                    parameters = totp,
                    onCopy = { code -> onCopy(totpLabel, code, true) })
            }

            if (item.content.urls.isNotEmpty()) {
                Text(
                    stringResource(R.string.detail_websites),
                    style = MaterialTheme.typography.titleSmall
                )
                item.content.urls.forEach { url ->
                    val websiteLabel = stringResource(R.string.detail_url)
                    FieldCard(
                        label = websiteLabel,
                        value = url,
                        onCopy = { onCopy(websiteLabel, url, false) },
                        extraAction = {
                            IconButton(onClick = { openUrl(context, url) }) {
                                Icon(
                                    painterResource(R.drawable.ic_open_in_new),
                                    contentDescription = stringResource(R.string.detail_open)
                                )
                            }
                        },
                    )
                }
            }

            val formatter = remember {
                DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM)
                    .withZone(ZoneId.systemDefault())
            }
            item.createdAt?.let { created ->
                Text(
                    stringResource(R.string.detail_created, formatter.format(created)),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            item.updatedAt?.let { updated ->
                Text(
                    stringResource(R.string.detail_updated, formatter.format(updated)),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }

    if (confirmDelete) {
        DeleteItemDialog(
            itemName = item?.content?.name.orEmpty(),
            onConfirm = {
                confirmDelete = false
                onDelete()
            },
            onDismiss = { confirmDelete = false },
        )
    }
}

@Composable
private fun DeleteItemDialog(itemName: String, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.vault_delete_title)) },
        text = { Text(stringResource(R.string.vault_delete_body, itemName)) },
        confirmButton = {
            TextButton(onClick = onConfirm) { Text(stringResource(R.string.action_remove)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) }
        },
    )
}

@Composable
private fun FieldCard(
    label: String,
    value: String,
    onCopy: () -> Unit,
    monospace: Boolean = false,
    extraAction: @Composable () -> Unit = {},
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = value,
                    style = MaterialTheme.typography.bodyLarge,
                    fontFamily = if (monospace) FontFamily.Monospace else null,
                )
            }
            extraAction()
            IconButton(onClick = onCopy) {
                Icon(
                    painterResource(R.drawable.ic_content_copy),
                    contentDescription = stringResource(R.string.action_copy)
                )
            }
        }
    }
}

@Composable
private fun TotpCard(label: String, parameters: TotpParameters, onCopy: (String) -> Unit) {
    var now by remember { mutableLongStateOf(Instant.now().epochSecond) }
    LaunchedEffect(parameters) {
        while (true) {
            now = Instant.now().epochSecond
            delay((1_000L - System.currentTimeMillis() % 1_000L).milliseconds)
        }
    }
    val code = remember(parameters, now / parameters.periodSeconds) { parameters.codeAt(now) }
    val remaining = parameters.secondsRemaining(now)

    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = code.chunked(3).joinToString(" "),
                    style = MaterialTheme.typography.headlineSmall,
                    fontFamily = FontFamily.Monospace,
                )
                LinearProgressIndicator(
                    progress = { remaining / parameters.periodSeconds.toFloat() },
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    pluralStringResource(R.plurals.detail_totp_expires, remaining, remaining),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            IconButton(onClick = { onCopy(code) }) {
                Icon(
                    painterResource(R.drawable.ic_content_copy),
                    contentDescription = stringResource(R.string.action_copy)
                )
            }
        }
    }
}

private fun openUrl(context: Context, url: String) =
    runCatching {
        val target = if (url.contains("://")) url else "https://$url"
        context.startActivity(
            Intent(
                Intent.ACTION_VIEW,
                target.toUri()
            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        )
    }

private const val MASK = "••••••••••••"

private fun previewDetailItem(
    id: String = "1",
    name: String = "GitHub",
    username: String = "preview@example.com",
    password: String = "Test . Password . 123",
    urls: List<String> = listOf(
        "https://github.com",
        "https://a.very.long.url.example.com/with/a/lot/of/segments/and/query?param1=value1&param2=value2&param3=value3",
    ),
    totp: String? = "ABCDEFGHIJKLMNOP",
    createdAt: Instant? = Instant.parse("2026-10-10T12:00:00Z"),
    updatedAt: Instant? = Instant.parse("2026-10-11T12:00:00Z"),
) = VaultItem(
    id = id,
    content = VaultItemContent(
        name = name,
        username = username,
        password = password,
        urls = urls,
        totp = totp,
    ),
    createdAt = createdAt,
    updatedAt = updatedAt,
    pendingSync = false,
)

@Composable
private fun PreviewThemed(content: @Composable () -> Unit) {
    SecurePasswordManagerTheme(dynamicColor = false) { content() }
}

@Composable
private fun PreviewItemDetailScreen(item: VaultItem? = previewDetailItem()) {
    PreviewThemed {
        ItemDetailScreenContent(
            item = item,
            onBack = {},
            onEdit = {},
            onCopy = { _, _, _ -> },
            onDelete = {},
        )
    }
}

@Preview(name = "Full item", group = "Item detail", showBackground = true)
@Composable
private fun ItemDetailFullItemPreview() = PreviewItemDetailScreen()

@Preview(name = "No username", group = "Item detail", showBackground = true)
@Composable
private fun ItemDetailNoUsernamePreview() = PreviewItemDetailScreen(
    item = previewDetailItem(username = "", urls = emptyList(), totp = null)
)

@Preview(name = "Name only", group = "Item detail", showBackground = true)
@Composable
private fun ItemDetailNameOnlyPreview() = PreviewItemDetailScreen(
    item = previewDetailItem(
        id = "3",
        name = "Router",
        username = "",
        password = "",
        urls = emptyList(),
        totp = null,
    )
)

@Preview(name = "No timestamps", group = "Item detail", showBackground = true)
@Composable
private fun ItemDetailNoTimestampsPreview() = PreviewItemDetailScreen(
    item = previewDetailItem(id = "4", createdAt = null, updatedAt = null)
)

@Preview(name = "Malformed authenticator secret", group = "Item detail", showBackground = true)
@Composable
private fun ItemDetailMalformedTotpPreview() = PreviewItemDetailScreen(
    item = previewDetailItem(id = "5", totp = "0189")
)

@Preview(name = "Long name", group = "Item detail", showBackground = true)
@Composable
private fun ItemDetailLongNamePreview() = PreviewItemDetailScreen(
    item = previewDetailItem(
        id = "6",
        name = "A very long service name that will not fit in the app bar",
    )
)

@Preview(name = "Not found", group = "Item detail", showBackground = true)
@Composable
private fun ItemDetailNotFoundPreview() = PreviewItemDetailScreen(item = null)

@Preview(name = "Dialog", group = "Item detail - Delete", showBackground = true)
@Composable
private fun ItemDetailDeleteDialogPreview() = PreviewThemed {
    Surface(modifier = Modifier.fillMaxSize()) {
        DeleteItemDialog(
            itemName = "Test Item",
            onConfirm = {},
            onDismiss = {},
        )
    }
}
