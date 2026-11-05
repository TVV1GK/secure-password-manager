package hu.urvdvy.android.secure_password_manager.e2e

import android.content.res.Configuration
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import dagger.hilt.android.testing.HiltAndroidTest
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.preference.Language
import hu.urvdvy.android.secure_password_manager.e2e.support.EndToEndTest
import hu.urvdvy.android.secure_password_manager.e2e.support.plural
import hu.urvdvy.android.secure_password_manager.e2e.support.string
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale
import kotlin.time.Duration.Companion.seconds

@HiltAndroidTest
class PreferencesEndToEndTest : EndToEndTest() {

    @After
    fun resetLanguage() =
        InstrumentationRegistry.getInstrumentation().runOnMainSync { Language.SYSTEM.apply() }

    @Test
    fun changesTheAutoLockTimeout() {
        registerAccountAndLogin()
        val autoLock = string(R.string.settings_auto_lock)
        app.openSettings()

        assertEquals(plural(R.plurals.auto_lock_minutes, 5), app.settingValue(autoLock))

        app.chooseSetting(autoLock, plural(R.plurals.auto_lock_minutes, 1))
        assertEquals(plural(R.plurals.auto_lock_minutes, 1), app.settingValue(autoLock))

        app.tap(autoLock)
        assertTrue(app.isSelectedInDialog(plural(R.plurals.auto_lock_minutes, 1)))
        assertFalse(app.isSelectedInDialog(plural(R.plurals.auto_lock_minutes, 5)))
        app.tapInDialog(string(R.string.action_cancel))
    }

    @Test
    fun locksAfterTheChosenTimeoutInTheBackground() {
        registerAccountAndLogin()
        app.openSettings()
        app.chooseSetting(
            string(R.string.settings_auto_lock),
            plural(R.plurals.auto_lock_minutes, 1),
        )

        runInBackgroundFor(SHORT_BACKGROUND_MILLIS)
        app.waitForVault()
        assertFalse(app.isShown(string(R.string.unlock_title)))

        runInBackgroundFor(ONE_MINUTE_BACKGROUND_MILLIS)
        app.waitForText(string(R.string.unlock_title))
        app.unlock(PASSWORD)
    }

    @Test
    fun changesTheTheme() {
        registerAccountAndLogin()
        val theme = string(R.string.settings_theme)
        app.openSettings()

        assertEquals(string(R.string.theme_system), app.settingValue(theme))

        app.chooseSetting(theme, string(R.string.theme_dark))
        app.waitForText(string(R.string.settings_profile))
        assertEquals(string(R.string.theme_dark), app.settingValue(theme))
        assertTrue(isNightMode())

        app.chooseSetting(theme, string(R.string.theme_light))
        app.waitForText(string(R.string.settings_profile))
        assertEquals(string(R.string.theme_light), app.settingValue(theme))
        assertFalse(isNightMode())
    }

    @Test
    fun changesTheLanguage() {
        registerAccountAndLogin()
        app.openSettings()

        app.chooseSetting(
            string(ENGLISH, R.string.settings_language),
            string(ENGLISH, R.string.language_hungarian),
        )
        app.waitForText(string(HUNGARIAN, R.string.settings_profile))
        assertEquals(
            string(HUNGARIAN, R.string.language_hungarian),
            app.settingValue(string(HUNGARIAN, R.string.settings_language)),
        )
        assertTrue(app.isShown(string(HUNGARIAN, R.string.settings_theme)))
        assertFalse(app.isShown(string(ENGLISH, R.string.settings_theme)))

        app.chooseSetting(
            string(HUNGARIAN, R.string.settings_language),
            string(HUNGARIAN, R.string.language_english),
        )
        app.waitForText(string(ENGLISH, R.string.settings_profile))
        assertEquals(
            string(ENGLISH, R.string.language_english),
            app.settingValue(string(ENGLISH, R.string.settings_language)),
        )
        assertTrue(app.isShown(string(ENGLISH, R.string.settings_theme)))
    }

    private fun runInBackgroundFor(millis: Long) {
        composeRule.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        Thread.sleep(millis)
        composeRule.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
    }

    private fun isNightMode(): Boolean {
        var night = false
        composeRule.activityRule.scenario.onActivity { activity ->
            night = activity.resources.configuration.uiMode and
                    Configuration.UI_MODE_NIGHT_MASK == Configuration.UI_MODE_NIGHT_YES
        }
        return night
    }

    private companion object {
        val ENGLISH: Locale = Locale.ENGLISH
        val HUNGARIAN: Locale = Locale.forLanguageTag("hu")

        val SHORT_BACKGROUND_MILLIS = 5.seconds.inWholeMilliseconds
        val ONE_MINUTE_BACKGROUND_MILLIS = 65.seconds.inWholeMilliseconds
    }
}
