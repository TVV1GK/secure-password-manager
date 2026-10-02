package hu.urvdvy.android.secure_password_manager.core.preference

import androidx.appcompat.app.AppCompatDelegate

enum class ThemeMode {
    SYSTEM,
    LIGHT,
    DARK,
    ;

    fun apply() {
        AppCompatDelegate.setDefaultNightMode(
            when (this) {
                SYSTEM -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
                LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
                DARK -> AppCompatDelegate.MODE_NIGHT_YES
            }
        )
    }

    companion object {
        val DEFAULT = SYSTEM
    }
}
