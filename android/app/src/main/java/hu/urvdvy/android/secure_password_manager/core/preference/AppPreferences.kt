package hu.urvdvy.android.secure_password_manager.core.preference

import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import hu.urvdvy.android.secure_password_manager.core.storage.ThemeMode

enum class AppLanguage(val tag: String?) {
    SYSTEM(null),
    ENGLISH("en"),
    HUNGARIAN("hu"),
    ;

    companion object {
        fun current(): AppLanguage {
            val tag = AppCompatDelegate.getApplicationLocales()[0]?.language ?: return SYSTEM
            return entries.firstOrNull { language -> language.tag == tag } ?: SYSTEM
        }
    }
}

fun AppLanguage.apply() {
    AppCompatDelegate.setApplicationLocales(
        tag?.let(LocaleListCompat::forLanguageTags) ?: LocaleListCompat.getEmptyLocaleList()
    )
}

fun ThemeMode.apply() {
    AppCompatDelegate.setDefaultNightMode(
        when (this) {
            ThemeMode.SYSTEM -> AppCompatDelegate.MODE_NIGHT_FOLLOW_SYSTEM
            ThemeMode.LIGHT -> AppCompatDelegate.MODE_NIGHT_NO
            ThemeMode.DARK -> AppCompatDelegate.MODE_NIGHT_YES
        }
    )
}
