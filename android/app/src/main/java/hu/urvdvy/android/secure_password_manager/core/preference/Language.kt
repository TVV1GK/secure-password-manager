package hu.urvdvy.android.secure_password_manager.core.preference

import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat

enum class Language(val tag: String?) {
    SYSTEM(null),
    ENGLISH("en"),
    HUNGARIAN("hu"),
    ;

    fun apply() {
        AppCompatDelegate.setApplicationLocales(
            tag?.let(LocaleListCompat::forLanguageTags) ?: LocaleListCompat.getEmptyLocaleList()
        )
    }

    companion object {
        fun current(): Language {
            val tag = AppCompatDelegate.getApplicationLocales()[0]?.language ?: return SYSTEM
            return entries.firstOrNull { language -> language.tag == tag } ?: SYSTEM
        }
    }
}
