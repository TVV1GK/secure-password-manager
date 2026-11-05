package hu.urvdvy.android.secure_password_manager.e2e

import dagger.hilt.android.testing.HiltAndroidTest
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.e2e.support.ApiClient
import hu.urvdvy.android.secure_password_manager.e2e.support.EndToEndTest
import hu.urvdvy.android.secure_password_manager.e2e.support.string
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@HiltAndroidTest
class SessionEndToEndTest : EndToEndTest() {

    @Test
    fun checksLoginForm() {
        ApiClient().register(EMAIL, PASSWORD)

        val emailField = string(R.string.field_email)
        val passwordField = string(R.string.field_master_password)
        val login = string(R.string.login_action)

        assertEquals("", app.valueOf(emailField))
        assertEquals("", app.valueOf(passwordField))
        assertFalse(app.isEnabled(login))
        app.type(emailField, EMAIL)
        assertFalse(app.isEnabled(login))
        app.type(passwordField, "other$PASSWORD")
        assertTrue(app.isEnabled(login))
        app.type(emailField, "   ")
        assertFalse(app.isEnabled(login))
        app.type(emailField, EMAIL)

        app.tap(login)
        app.waitForText(INVALID_CREDENTIALS, substring = true)
        assertTrue(app.isShown(string(R.string.login_title)))

        app.type(passwordField, "")
        assertFalse(app.isEnabled(login))
        assertFalse(app.isShown(INVALID_CREDENTIALS, substring = true))

        app.loginToVault(EMAIL, PASSWORD)
    }

    @Test
    fun logsBackInAfterLoggingOut() {
        registerAccountAndLogin()

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)

        app.logout()

        app.loginToVault(EMAIL, PASSWORD)
        app.waitForText(ITEM_NAME)
    }

    @Test
    fun locksAndUnlocksTheVault() {
        registerAccountAndLogin()

        val passwordField = string(R.string.field_master_password)
        val unlock = string(R.string.unlock_action)
        val wrongPassword = string(R.string.error_wrong_password)

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)

        app.lockNow()

        assertEquals("", app.valueOf(passwordField))
        assertFalse(app.isEnabled(unlock))
        app.type(passwordField, "other$PASSWORD")
        assertTrue(app.isEnabled(unlock))

        app.tap(unlock)
        app.waitForText(wrongPassword)
        assertTrue(app.isShown(string(R.string.unlock_title)))

        app.type(passwordField, "")
        assertFalse(app.isEnabled(unlock))
        assertFalse(app.isShown(wrongPassword))

        app.unlock(PASSWORD)
        assertTrue(app.isShown(string(R.string.settings_lock_now)))
        app.openVault()
        app.waitForText(ITEM_NAME)
    }

    @Test
    fun logsOutFromTheLockedVault() {
        registerAccountAndLogin()

        app.lockNow()

        app.tap(string(R.string.action_logout))
        app.tapInDialog(string(R.string.action_logout))

        app.waitForText(string(R.string.login_title))
    }

    private companion object {
        const val ITEM_NAME = "item-NAME-1234"
        const val ITEM_USERNAME = "item-USERNAME-1234"
        const val ITEM_PASSWORD = "item-PASSWORD-1234"
    }
}
