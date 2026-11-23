package hu.urvdvy.android.secure_password_manager.ui.feature.vault

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.api.vault.SyncStatus
import hu.urvdvy.android.secure_password_manager.api.vault.VaultItem
import hu.urvdvy.android.secure_password_manager.api.vault.VaultItemContent
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme
import java.time.Instant

@Composable
fun VaultScreen(
    onOpenItem: (String) -> Unit,
    onEditItem: (String) -> Unit,
    viewModel: VaultViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val pendingRemoval by viewModel.pendingRemoval.collectAsStateWithLifecycle()

    LifecycleResumeEffect(Unit) {
        viewModel.syncQuietly()
        onPauseOrDispose { }
    }

    VaultScreenContent(
        state = state,
        pendingRemoval = pendingRemoval,
        onOpenItem = onOpenItem,
        onEditItem = onEditItem,
        onQueryChange = viewModel::onQueryChange,
        onSortOrderChange = viewModel::onSortOrderChange,
        onFilterToggle = viewModel::onFilterToggle,
        onRefresh = viewModel::refresh,
        onRequestRemoval = viewModel::requestRemoval,
        onConfirmRemoval = viewModel::confirmRemoval,
        onDismissRemoval = viewModel::dismissRemoval,
    )
}

@Composable
private fun VaultScreenContent(
    modifier: Modifier = Modifier,
    state: VaultUiState,
    pendingRemoval: VaultItem?,
    onOpenItem: (String) -> Unit,
    onEditItem: (String) -> Unit,
    onQueryChange: (String) -> Unit,
    onSortOrderChange: (VaultSortOrder) -> Unit,
    onFilterToggle: (VaultFilter) -> Unit,
    onRefresh: () -> Unit,
    onRequestRemoval: (VaultItem) -> Unit,
    onConfirmRemoval: () -> Unit,
    onDismissRemoval: () -> Unit,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .statusBarsPadding()
    ) {
        SearchAndSortBar(
            query = state.query,
            onQueryChange = onQueryChange,
            sortOrder = state.sortOrder,
            onSortOrderChange = onSortOrderChange,
        )
        FilterBar(filters = state.filters, onFilterToggle = onFilterToggle)
        SyncBanner(status = state.syncStatus, pendingChanges = state.pendingChanges)

        PullToRefreshBox(
            isRefreshing = state.isRefreshing,
            onRefresh = onRefresh,
            modifier = Modifier.fillMaxSize(),
        ) {
            if (state.items.isEmpty()) {
                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    item {
                        Text(
                            text = stringResource(if (state.vaultIsEmpty) R.string.vault_empty else R.string.vault_no_results),
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 32.dp, vertical = 48.dp),
                        )
                    }
                }
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    items(state.items, key = VaultItem::id) { item ->
                        VaultItemRow(
                            item = item,
                            onClick = { onOpenItem(item.id) },
                            onEdit = { onEditItem(item.id) },
                            onRemove = { onRequestRemoval(item) },
                        )
                        HorizontalDivider(modifier = Modifier.padding(start = 72.dp))
                    }
                }
            }
        }
    }

    pendingRemoval?.let { item ->
        AlertDialog(
            onDismissRequest = onDismissRemoval,
            title = { Text(stringResource(R.string.vault_delete_title)) },
            text = { Text(stringResource(R.string.vault_delete_body, item.content.name)) },
            confirmButton = {
                TextButton(onClick = onConfirmRemoval) { Text(stringResource(R.string.action_remove)) }
            },
            dismissButton = {
                TextButton(onClick = onDismissRemoval) { Text(stringResource(R.string.action_cancel)) }
            },
        )
    }
}

@Composable
private fun SearchAndSortBar(
    query: String,
    onQueryChange: (String) -> Unit,
    sortOrder: VaultSortOrder,
    onSortOrderChange: (VaultSortOrder) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        OutlinedTextField(
            value = query,
            onValueChange = onQueryChange,
            placeholder = { Text(stringResource(R.string.vault_search)) },
            leadingIcon = {
                Icon(
                    painterResource(R.drawable.ic_search),
                    contentDescription = null
                )
            },
            trailingIcon = {
                if (query.isNotEmpty()) {
                    IconButton(onClick = { onQueryChange("") }) {
                        Icon(
                            painterResource(R.drawable.ic_close),
                            contentDescription = stringResource(R.string.action_clear)
                        )
                    }
                }
            },
            singleLine = true,
            shape = MaterialTheme.shapes.extraLarge,
            modifier = Modifier.weight(1f),
        )

        var expanded by remember { mutableStateOf(false) }
        Box {
            IconButton(onClick = { expanded = true }) {
                Icon(
                    painterResource(R.drawable.ic_sort),
                    contentDescription = stringResource(R.string.vault_sort)
                )
            }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                VaultSortOrder.entries.forEach { order ->
                    DropdownMenuItem(
                        text = { Text(stringResource(order.label())) },
                        leadingIcon = {
                            RadioButton(
                                selected = order == sortOrder,
                                onClick = null
                            )
                        },
                        onClick = {
                            onSortOrderChange(order)
                            expanded = false
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun FilterBar(
    filters: Set<VaultFilter>,
    onFilterToggle: (VaultFilter) -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        VaultFilter.entries.forEach { filter ->
            val selected = filter in filters
            FilterChip(
                selected = selected,
                onClick = { onFilterToggle(filter) },
                label = { Text(stringResource(filter.label())) },
                leadingIcon = if (selected) {
                    {
                        Icon(
                            painterResource(R.drawable.ic_check),
                            contentDescription = null,
                            modifier = Modifier.size(FilterChipDefaults.IconSize),
                        )
                    }
                } else {
                    null
                },
            )
        }
    }
}

@Composable
private fun SyncBanner(status: SyncStatus, pendingChanges: Int) {
    val message = when {
        status is SyncStatus.Offline -> stringResource(R.string.vault_status_offline)
        status is SyncStatus.Failed -> status.message
            ?: stringResource(R.string.vault_status_failed)

        pendingChanges > 0 && status !is SyncStatus.Syncing ->
            pluralStringResource(R.plurals.vault_status_pending, pendingChanges, pendingChanges)

        else -> return
    }
    val isError = status is SyncStatus.Failed
    Surface(
        color = if (isError) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.secondaryContainer,
        contentColor = if (isError) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onSecondaryContainer,
        shape = MaterialTheme.shapes.medium,
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp),
    ) {
        Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(
                painter = painterResource(if (isError) R.drawable.ic_sync_problem else R.drawable.ic_cloud_off),
                contentDescription = null,
                modifier = Modifier.size(20.dp),
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                modifier = Modifier.padding(start = 12.dp)
            )
        }
    }
}

@Composable
private fun VaultItemRow(
    item: VaultItem,
    onClick: () -> Unit,
    onEdit: () -> Unit,
    onRemove: () -> Unit,
) {
    ListItem(
        modifier = Modifier.clickable(onClick = onClick),
        leadingContent = { Monogram(item.content.name) },
        headlineContent = {
            Text(
                item.content.name,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        },
        supportingContent = {
            Text(
                text = item.content.username.ifBlank { stringResource(R.string.vault_item_no_username) },
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        },
        trailingContent = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (item.pendingSync) {
                    Icon(
                        painter = painterResource(R.drawable.ic_cloud_off),
                        contentDescription = stringResource(R.string.vault_pending_sync),
                        tint = MaterialTheme.colorScheme.outline,
                        modifier = Modifier.size(18.dp),
                    )
                }
                var expanded by remember { mutableStateOf(false) }
                Box {
                    IconButton(onClick = { expanded = true }) {
                        Icon(
                            painterResource(R.drawable.ic_more_vert),
                            contentDescription = stringResource(R.string.vault_item_menu)
                        )
                    }
                    DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.action_edit)) },
                            leadingIcon = {
                                Icon(
                                    painterResource(R.drawable.ic_edit),
                                    contentDescription = null
                                )
                            },
                            onClick = {
                                expanded = false
                                onEdit()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(R.string.action_remove)) },
                            leadingIcon = {
                                Icon(
                                    painterResource(R.drawable.ic_delete),
                                    contentDescription = null
                                )
                            },
                            onClick = {
                                expanded = false
                                onRemove()
                            },
                        )
                    }
                }
            }
        },
    )
}

@Composable
private fun Monogram(name: String) {
    Box(
        modifier = Modifier
            .size(40.dp)
            .background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = name.trim().take(1).uppercase(),
            style = MaterialTheme.typography.titleMedium,
            color = MaterialTheme.colorScheme.onPrimaryContainer,
        )
    }
}

private fun VaultSortOrder.label(): Int = when (this) {
    VaultSortOrder.NAME_ASCENDING -> R.string.sort_name_ascending
    VaultSortOrder.NAME_DESCENDING -> R.string.sort_name_descending
    VaultSortOrder.RECENTLY_UPDATED -> R.string.sort_recently_updated
    VaultSortOrder.RECENTLY_CREATED -> R.string.sort_recently_created
}

private fun VaultFilter.label(): Int = when (this) {
    VaultFilter.HAS_TOTP -> R.string.filter_has_totp
    VaultFilter.HAS_MULTIPLE_WEBSITES -> R.string.filter_has_multiple_websites
}

private fun previewItem(
    id: String,
    name: String,
    username: String = "",
    urls: List<String> = emptyList(),
    pendingSync: Boolean = false,
) = VaultItem(
    id = id,
    content = VaultItemContent(
        name = name,
        username = username,
        password = "Test . Password . 123",
        urls = urls,
    ),
    createdAt = Instant.parse("2026-10-10T12:00:00Z"),
    updatedAt = Instant.parse("2026-10-11T12:00:00Z"),
    pendingSync = pendingSync,
)

private val previewItems = listOf(
    previewItem("1", "GitHub", "preview@example.com", listOf("https://github.com")),
    previewItem("2", "Facebook", "preview.example", listOf("https://www.facebook.com")),
    previewItem("3", "Bank"),
    previewItem(
        id = "4",
        name = "A very long service name that does not fit on a single line",
        username = "a.very.long.username@a.very.long.domain.com",
        pendingSync = true,
    ),
)

private val previewPendingItem = previewItem("5", "Router", "admin", pendingSync = true)

private fun previewState(
    items: List<VaultItem> = previewItems,
    vaultIsEmpty: Boolean = items.isEmpty(),
    query: String = "",
    sortOrder: VaultSortOrder = VaultSortOrder.NAME_ASCENDING,
    filters: Set<VaultFilter> = emptySet(),
    syncStatus: SyncStatus = SyncStatus.Idle,
    pendingChanges: Int = items.count(VaultItem::pendingSync),
    isRefreshing: Boolean = false,
) = VaultUiState(
    items = items,
    vaultIsEmpty = vaultIsEmpty,
    query = query,
    sortOrder = sortOrder,
    filters = filters,
    syncStatus = syncStatus,
    pendingChanges = pendingChanges,
    isRefreshing = isRefreshing,
)

@Composable
private fun PreviewThemed(content: @Composable () -> Unit) {
    SecurePasswordManagerTheme(dynamicColor = false) { content() }
}

@Composable
private fun PreviewVaultScreen(
    state: VaultUiState = previewState(),
    pendingRemoval: VaultItem? = null
) {
    PreviewThemed {
        VaultScreenContent(
            state = state,
            pendingRemoval = pendingRemoval,
            onOpenItem = {},
            onEditItem = {},
            onQueryChange = {},
            onSortOrderChange = {},
            onFilterToggle = {},
            onRefresh = {},
            onRequestRemoval = {},
            onConfirmRemoval = {},
            onDismissRemoval = {},
        )
    }
}

@Preview(name = "Items", group = "Vault", showBackground = true)
@Composable
private fun VaultItemsPreview() = PreviewVaultScreen()

@Preview(name = "Empty", group = "Vault", showBackground = true)
@Composable
private fun VaultEmptyPreview() = PreviewVaultScreen(state = previewState(items = emptyList()))

@Preview(name = "No search results", group = "Vault", showBackground = true)
@Composable
private fun VaultNoSearchResultsPreview() = PreviewVaultScreen(
    state = previewState(items = emptyList(), vaultIsEmpty = false, query = "netflix")
)

@Preview(name = "Search active", group = "Vault", showBackground = true)
@Composable
private fun VaultSearchActivePreview() = PreviewVaultScreen(
    state = previewState(items = previewItems.take(1), vaultIsEmpty = false, query = "git")
)

@Preview(name = "Filters active", group = "Vault", showBackground = true)
@Composable
private fun VaultFiltersActivePreview() = PreviewVaultScreen(
    state = previewState(
        items = previewItems.take(1),
        vaultIsEmpty = false,
        filters = setOf(VaultFilter.HAS_TOTP),
    )
)

@Preview(name = "Refreshing", group = "Vault", showBackground = true)
@Composable
private fun VaultRefreshingPreview() = PreviewVaultScreen(state = previewState(isRefreshing = true))

@Preview(name = "Dialog", group = "Vault - Delete", showBackground = true)
@Composable
private fun VaultDeleteDialogPreview() = PreviewVaultScreen(
    pendingRemoval = previewItems[0]
)

@Preview(name = "Offline", group = "Vault - Sync banner", showBackground = true)
@Composable
private fun VaultSyncBannerOfflinePreview() = PreviewThemed {
    SyncBanner(status = SyncStatus.Offline, pendingChanges = 0)
}

@Preview(name = "Sync failed", group = "Vault - Sync banner", showBackground = true)
@Composable
private fun VaultSyncBannerSyncFailedPreview() = PreviewThemed {
    SyncBanner(status = SyncStatus.Failed(null), pendingChanges = 0)
}

@Preview(name = "Sync failed with reason", group = "Vault - Sync banner", showBackground = true)
@Composable
private fun VaultSyncBannerSyncFailedWithReasonPreview() = PreviewThemed {
    SyncBanner(status = SyncStatus.Failed("The vault could not be merged."), pendingChanges = 0)
}

@Preview(name = "One pending change", group = "Vault - Sync banner", showBackground = true)
@Composable
private fun VaultSyncBannerOnePendingChangePreview() = PreviewThemed {
    SyncBanner(status = SyncStatus.Idle, pendingChanges = 1)
}

@Preview(name = "Pending changes", group = "Vault - Sync banner", showBackground = true)
@Composable
private fun VaultSyncBannerPendingChangesPreview() = PreviewThemed {
    SyncBanner(status = SyncStatus.Idle, pendingChanges = 3)
}

@Preview(name = "Standard", group = "Vault - List item row", showBackground = true)
@Composable
private fun VaultListItemRowStandardPreview() = PreviewThemed {
    VaultItemRow(item = previewItems[0], onClick = {}, onEdit = {}, onRemove = {})
}

@Preview(name = "No username", group = "Vault - List item row", showBackground = true)
@Composable
private fun VaultListItemRowNoUsernamePreview() = PreviewThemed {
    VaultItemRow(item = previewItems[2], onClick = {}, onEdit = {}, onRemove = {})
}

@Preview(name = "Pending sync", group = "Vault - List item row", showBackground = true)
@Composable
private fun VaultListItemRowPendingSyncPreview() = PreviewThemed {
    VaultItemRow(item = previewPendingItem, onClick = {}, onEdit = {}, onRemove = {})
}

@Preview(name = "Long name", group = "Vault - List item row", showBackground = true)
@Composable
private fun VaultListItemRowLongNamePreview() = PreviewThemed {
    VaultItemRow(item = previewItems[3], onClick = {}, onEdit = {}, onRemove = {})
}
