package hu.urvdvy.android.secure_password_manager.e2e.support

import android.content.res.Configuration
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.test.platform.app.InstrumentationRegistry
import java.util.Locale

private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

private val TEST_LOCALE: Locale = Locale.ENGLISH

private fun resources(locale: Locale) = context.createConfigurationContext(
    Configuration(context.resources.configuration).apply { setLocale(locale) }
).resources

fun plural(@PluralsRes id: Int, count: Int): String =
    resources(TEST_LOCALE).getQuantityString(id, count, count)

fun string(locale: Locale, @StringRes id: Int, vararg args: Any): String =
    resources(locale).getString(id, *args)

fun string(@StringRes id: Int, vararg args: Any): String = string(TEST_LOCALE, id, *args)
