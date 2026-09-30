package hu.urvdvy.android.secure_password_manager.core.storage

import android.content.Context
import androidx.core.content.edit
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

enum class ThemeMode {
    SYSTEM,
    LIGHT,
    DARK,
    ;

    companion object {
        val DEFAULT = SYSTEM
    }
}

enum class AutoLockTimeout(val minutes: Int) {
    ONE_MINUTE(1),
    TWO_MINUTES(2),
    FIVE_MINUTES(5),
    TEN_MINUTES(10),
    FIFTEEN_MINUTES(15),
    ;

    val millis: Long get() = minutes * 60_000L

    companion object {
        val DEFAULT = FIVE_MINUTES
    }
}

@Singleton
class SettingsStore @Inject constructor(
    @ApplicationContext context: Context,
) {

    private val preferences = context.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)

    private val _themeMode = MutableStateFlow(readEnum(KEY_THEME, ThemeMode.DEFAULT))
    val themeMode: StateFlow<ThemeMode> = _themeMode.asStateFlow()

    private val _autoLockTimeout =
        MutableStateFlow(readEnum(KEY_AUTO_LOCK, AutoLockTimeout.DEFAULT))
    val autoLockTimeout: StateFlow<AutoLockTimeout> = _autoLockTimeout.asStateFlow()

    fun setThemeMode(mode: ThemeMode) {
        preferences.edit { putString(KEY_THEME, mode.name) }
        _themeMode.value = mode
    }

    fun setAutoLockTimeout(timeout: AutoLockTimeout) {
        preferences.edit { putString(KEY_AUTO_LOCK, timeout.name) }
        _autoLockTimeout.value = timeout
    }

    private inline fun <reified T : Enum<T>> readEnum(key: String, default: T): T =
        preferences.getString(key, null)
            ?.let { name -> enumValues<T>().firstOrNull { value -> value.name == name } }
            ?: default

    private companion object {
        const val PREFERENCES_NAME = "spm_settings"
        const val KEY_THEME = "settings.theme"
        const val KEY_AUTO_LOCK = "settings.autoLock"
    }
}
