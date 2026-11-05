package hu.urvdvy.android.secure_password_manager.e2e.support

import android.content.res.Configuration
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.test.platform.app.InstrumentationRegistry
import java.util.Locale

private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

private val resources get() = context.resources

fun string(@StringRes id: Int, vararg args: Any): String = resources.getString(id, *args)

fun plural(@PluralsRes id: Int, count: Int): String = resources.getQuantityString(id, count, count)

fun string(locale: Locale, @StringRes id: Int, vararg args: Any): String =
    context.createConfigurationContext(
        Configuration(resources.configuration).apply { setLocale(locale) }
    ).resources.getString(id, *args)
