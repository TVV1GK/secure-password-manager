package hu.urvdvy.android.secure_password_manager.ui.route.main

import androidx.annotation.DrawableRes
import androidx.annotation.StringRes
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavDestination.Companion.hierarchy
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.ui.feature.settings.SettingsScreen
import hu.urvdvy.android.secure_password_manager.ui.feature.vault.VaultScreen
import hu.urvdvy.android.secure_password_manager.ui.feature.vault.item.detail.ItemDetailScreen
import hu.urvdvy.android.secure_password_manager.ui.feature.vault.item.editor.ItemEditorScreen
import kotlinx.serialization.Serializable
import kotlin.reflect.KClass

@Serializable
data object VaultRoute

@Serializable
data object AddItemRoute

@Serializable
data object SettingsRoute

@Serializable
data class ItemDetailRoute(val itemId: String)

@Serializable
data class EditItemRoute(val itemId: String)

private enum class TopLevelDestination(
    val route: Any,
    val routeClass: KClass<*>,
    @param:DrawableRes val icon: Int,
    @param:StringRes val label: Int,
) {
    VAULT(VaultRoute, VaultRoute::class, R.drawable.ic_key, R.string.nav_vault),
    ADD(AddItemRoute, AddItemRoute::class, R.drawable.ic_add, R.string.nav_add),
    SETTINGS(SettingsRoute, SettingsRoute::class, R.drawable.ic_settings, R.string.nav_settings),
}

@Composable
fun MainScreen(
    modifier: Modifier = Modifier,
    navController: NavHostController = rememberNavController(),
) {
    val snackbarHostState = remember { SnackbarHostState() }
    val backStackEntry by navController.currentBackStackEntryAsState()
    val destination = backStackEntry?.destination
    val onTopLevel = TopLevelDestination.entries.any { top ->
        destination?.hasRoute(top.routeClass) == true
    }

    Scaffold(
        modifier = modifier.fillMaxSize(),
        snackbarHost = { SnackbarHost(snackbarHostState) },
        bottomBar = {
            if (onTopLevel) {
                NavigationBar {
                    TopLevelDestination.entries.forEach { top ->
                        val selected = destination?.hierarchy?.any { navDestination ->
                            navDestination.hasRoute(top.routeClass)
                        } == true
                        NavigationBarItem(
                            selected = selected,
                            onClick = { navController.navigateToTopLevel(top.route) },
                            icon = { Icon(painterResource(top.icon), contentDescription = null) },
                            label = { Text(stringResource(top.label)) },
                        )
                    }
                }
            }
        },
    ) { padding ->
        NavHost(
            navController = navController,
            startDestination = VaultRoute,
            modifier = Modifier
                .padding(padding)
                .consumeWindowInsets(padding),
        ) {
            composable<VaultRoute> {
                VaultScreen(
                    onOpenItem = { id -> navController.navigate(ItemDetailRoute(id)) },
                    onEditItem = { id -> navController.navigate(EditItemRoute(id)) },
                )
            }
            composable<ItemDetailRoute> {
                ItemDetailScreen(
                    snackbarHostState = snackbarHostState,
                    onBack = { navController.popBackStack() },
                    onEdit = { id -> navController.navigate(EditItemRoute(id)) },
                )
            }
            composable<AddItemRoute> {
                ItemEditorScreen(
                    snackbarHostState = snackbarHostState,
                    onSaved = { navController.navigateToTopLevel(VaultRoute) },
                    onBack = null,
                )
            }
            composable<SettingsRoute> { SettingsScreen(snackbarHostState = snackbarHostState) }
            composable<EditItemRoute> {
                ItemEditorScreen(
                    snackbarHostState = snackbarHostState,
                    onSaved = { navController.popBackStack() },
                    onBack = { navController.popBackStack() },
                )
            }
        }
    }
}

private fun NavHostController.navigateToTopLevel(route: Any) {
    navigate(route) {
        popUpTo(graph.findStartDestination().id) { saveState = true }
        launchSingleTop = true
        restoreState = true
    }
}
