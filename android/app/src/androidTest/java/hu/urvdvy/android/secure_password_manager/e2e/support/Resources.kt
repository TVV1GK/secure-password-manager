package hu.urvdvy.android.secure_password_manager.e2e.support

import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.test.platform.app.InstrumentationRegistry

private val resources get() = InstrumentationRegistry.getInstrumentation().targetContext.resources

fun string(@StringRes id: Int, vararg args: Any): String = resources.getString(id, *args)

fun plural(@PluralsRes id: Int, count: Int): String = resources.getQuantityString(id, count, count)
