package hu.urvdvy.android.secure_password_manager.core.preference

import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat

enum class Language(val tag: String?) {
    SYSTEM(null),
    ENGLISH("en"),
    HUNGARIAN("hu"),
    ;

    fun apply() = AppCompatDelegate.setApplicationLocales(
        tag?.let(LocaleListCompat::forLanguageTags) ?: LocaleListCompat.getEmptyLocaleList()
    )

    companion object {
        fun current(): Language =
            AppCompatDelegate.getApplicationLocales()[0]?.language?.let { tag ->
                entries.firstOrNull { language -> language.tag == tag }
            } ?: SYSTEM
    }
}
