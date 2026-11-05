package hu.urvdvy.android.secure_password_manager.e2e

import androidx.compose.ui.test.hasText
import dagger.hilt.android.testing.HiltAndroidTest
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.e2e.support.EndToEndTest
import hu.urvdvy.android.secure_password_manager.e2e.support.string
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@HiltAndroidTest
class VaultEndToEndTest : EndToEndTest() {

    @Test
    fun checksItemForm() {
        registerAccountAndLogin()

        val nameField = string(R.string.field_name) + " *"
        val totpField = string(R.string.field_totp)
        val passwordField = string(R.string.field_password)
        val save = string(R.string.action_save)
        val editorTitle = string(R.string.editor_add_title)

        app.tap(string(R.string.nav_add))
        app.waitForText(editorTitle)

        assertTrue(app.isEnabled(save))
        assertFalse(app.hasError(nameField))
        assertFalse(app.hasError(totpField))

        app.tap(save)
        assertTrue(app.hasError(nameField))
        assertTrue(app.isShown(string(R.string.editor_name_required)))
        assertTrue(app.isShown(editorTitle))

        app.type(nameField, "   ")
        assertTrue(app.hasError(nameField))
        app.type(nameField, ITEM_NAME)
        assertFalse(app.hasError(nameField))
        assertFalse(app.isShown(string(R.string.editor_name_required)))

        app.type(totpField, INVALID_TOTP_KEY)
        app.tap(save)
        assertTrue(app.hasError(totpField))
        assertTrue(app.isShown(string(R.string.editor_totp_invalid)))
        assertTrue(app.isShown(editorTitle))

        app.type(totpField, TOTP_KEY)
        assertFalse(app.hasError(totpField))
        assertFalse(app.isShown(string(R.string.editor_totp_invalid)))

        assertTrue(app.valueOf(passwordField).isEmpty())
        app.tap(string(R.string.editor_generate))
        app.waitForText(string(R.string.generator_title))
        app.tapInDialog(string(R.string.generator_use))
        assertTrue(app.valueOf(passwordField).isNotEmpty())

        app.type(string(R.string.field_username), ITEM_USERNAME)
        app.tap(save)
        app.waitUntilGone(hasText(editorTitle))
        app.waitForText(ITEM_NAME)
        app.waitForText(ITEM_USERNAME)
    }

    @Test
    fun addsAnItem() {
        registerAccountAndLogin()

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)

        app.waitForText(ITEM_USERNAME)
        assertFalse(app.isShown(string(R.string.vault_empty)))
    }

    @Test
    fun showsTheItemDetails() {
        registerAccountAndLogin()

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)

        app.openItem(ITEM_NAME)

        app.waitForText(ITEM_USERNAME)
        assertFalse(app.isShown(ITEM_PASSWORD))
        app.tapIcon(string(R.string.action_show_password))
        app.waitForText(ITEM_PASSWORD)
    }

    @Test
    fun editsAnItem() {
        registerAccountAndLogin()

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)
        app.openItem(ITEM_NAME)

        app.changeUsernameOfOpenItem(OTHER_USERNAME)

        app.tapIcon(string(R.string.action_back))
        app.waitForText(OTHER_USERNAME)
        assertFalse(app.isShown(ITEM_USERNAME))
    }

    @Test
    fun removesAnItem() {
        registerAccountAndLogin()

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)
        app.openItem(ITEM_NAME)

        app.removeOpenItem()

        app.waitForText(string(R.string.vault_empty))
        assertFalse(app.isShown(ITEM_NAME))
    }

    @Test
    fun keepsTheItemsOnTheServerAcrossLogins() {
        registerAccountAndLogin()

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)
        app.addItem(OTHER_NAME, "", ITEM_PASSWORD)
        app.waitForSync()

        app.logout()
        app.loginToVault(EMAIL, PASSWORD)

        app.waitForText(ITEM_NAME)
        app.waitForText(OTHER_NAME)
        app.openItem(ITEM_NAME)
        app.tapIcon(string(R.string.action_show_password))
        app.waitForText(ITEM_PASSWORD)
    }

    @Test
    fun syncsEditsAndRemovalsToTheServer() {
        registerAccountAndLogin()

        app.addItem(ITEM_NAME, ITEM_USERNAME, ITEM_PASSWORD)
        app.addItem(OTHER_NAME, "", ITEM_PASSWORD)
        app.openItem(ITEM_NAME)
        app.changeUsernameOfOpenItem(OTHER_USERNAME)
        app.tapIcon(string(R.string.action_back))
        app.openItem(OTHER_NAME)
        app.removeOpenItem()
        app.waitForSync()

        app.logout()
        app.loginToVault(EMAIL, PASSWORD)

        app.waitForText(OTHER_USERNAME)
        assertTrue(app.isShown(ITEM_NAME))
        assertFalse(app.isShown(OTHER_NAME))
        assertFalse(app.isShown(ITEM_USERNAME))
    }

    private companion object {
        const val ITEM_NAME = "item-NAME-1234"
        const val ITEM_USERNAME = "item-USERNAME-1234"
        const val ITEM_PASSWORD = "item-PASSWORD-1234"
        const val OTHER_NAME = "other$ITEM_NAME"
        const val OTHER_USERNAME = "other$ITEM_USERNAME"

        const val TOTP_KEY = "JBSWY3DPEHPK3PXP"
        const val INVALID_TOTP_KEY = "0189!"
    }
}
