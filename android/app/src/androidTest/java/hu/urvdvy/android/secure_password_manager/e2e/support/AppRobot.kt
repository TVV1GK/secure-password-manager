package hu.urvdvy.android.secure_password_manager.e2e.support

import android.util.Log
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isOff
import androidx.compose.ui.test.isOn
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.printToLog
import androidx.test.espresso.Espresso
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.crypto.TotpParameters
import java.time.Instant
import kotlin.time.Duration.Companion.seconds

class Authenticator(val parameters: TotpParameters, private val usedStep: Long) {

    fun freshCode(): String {
        while (currentStep() <= usedStep) Thread.sleep(500)
        return parameters.codeAt(Instant.now().epochSecond)
    }

    private fun currentStep() = Instant.now().epochSecond / parameters.periodSeconds
}

class AppRobot(private val rule: ComposeTestRule) {

    // region Primitive helpers

    fun waitFor(matcher: SemanticsMatcher, timeoutMillis: Long = NETWORK_TIMEOUT) =
        waitAndDumpOnTimeout(
            "Waiting for ${matcher.description}", timeoutMillis,
        ) { rule.onAllNodes(matcher).fetchSemanticsNodes().isNotEmpty() }

    fun waitForText(
        text: String,
        substring: Boolean = false,
        timeoutMillis: Long = NETWORK_TIMEOUT
    ) = waitFor(hasText(text, substring = substring), timeoutMillis)

    fun waitUntilGone(matcher: SemanticsMatcher, timeoutMillis: Long = NETWORK_TIMEOUT) =
        waitAndDumpOnTimeout(
            "Waiting for ${matcher.description} to disappear", timeoutMillis,
        ) { rule.onAllNodes(matcher).fetchSemanticsNodes().isEmpty() }

    private fun waitAndDumpOnTimeout(what: String, timeoutMillis: Long, condition: () -> Boolean) {
        try {
            rule.waitUntil(timeoutMillis, condition)
        } catch (e: ComposeTimeoutException) {
            Log.e(LOG_TAG, "$what timed out after ${timeoutMillis}ms. The screen was:")
            rule.onAllNodes(isRoot()).fetchSemanticsNodes().indices.forEach { index ->
                rule.onAllNodes(isRoot())[index].printToLog(LOG_TAG)
            }
            throw AssertionError("$what timed out after ${timeoutMillis}ms.", e)
        }
    }

    fun isShown(text: String, substring: Boolean = false) =
        rule.onAllNodes(hasText(text, substring = substring)).fetchSemanticsNodes().isNotEmpty()

    fun isEnabled(text: String) =
        awaitNode(hasText(text) and hasClickAction() and !inDialog).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.Disabled) == null

    fun isEnabledInDialog(text: String) =
        awaitNode(hasText(text) and hasClickAction() and inDialog).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.Disabled) == null

    fun hasError(label: String) =
        awaitNode(field(label)).fetchSemanticsNode().config.contains(SemanticsProperties.Error)

    fun valueOf(label: String) =
        awaitNode(field(label)).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

    fun settingValue(title: String): String =
        awaitNode(hasText(title) and hasClickAction() and !inDialog).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.Text).orEmpty()
            .map { text -> text.text }
            .single { text -> text != title }

    fun isSelectedInDialog(option: String) =
        awaitNode(hasText(option) and hasClickAction() and inDialog).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.Selected) == true

    private fun field(label: String) = hasText(label) and hasSetTextAction()

    fun type(label: String, value: String) {
        awaitNode(field(label)).scrolledIntoView()
            .performTextReplacement(value)
        Espresso.closeSoftKeyboard()
        rule.waitForIdle()
    }

    fun tap(text: String) =
        awaitNode(hasText(text) and hasClickAction() and !inDialog).scrolledIntoView()
            .performClick()

    fun tapIcon(description: String) =
        awaitNode(hasContentDescription(description) and hasClickAction()).performClick()

    fun tapInDialog(text: String) =
        awaitNode(hasText(text) and hasClickAction() and inDialog).scrolledIntoView().performClick()

    private fun awaitNode(matcher: SemanticsMatcher): SemanticsNodeInteraction {
        waitFor(matcher, UI_TIMEOUT)
        return rule.onNode(matcher)
    }

    fun dialogTexts() = rule.onAllNodes(inDialog, useUnmergedTree = true).fetchSemanticsNodes()
        .flatMap { node -> node.config.getOrNull(SemanticsProperties.Text).orEmpty() }
        .map { text -> text.text }

    private fun SemanticsNodeInteraction.scrolledIntoView() = apply {
        if (hasAnyAncestor(hasScrollAction()).matches(fetchSemanticsNode())) performScrollTo()
    }

    private val inDialog = hasAnyAncestor(isDialog())

    // endregion

    // region Account

    fun startRegistration(email: String, password: String) {
        tap(string(R.string.login_create_account))
        type(string(R.string.field_email), email)
        type(string(R.string.field_master_password), password)
        type(string(R.string.field_confirm_password), password)
    }

    fun verifyEmail(code: String) {
        waitForText(string(R.string.verify_email_title))
        type(string(R.string.field_code), code)
        tap(string(R.string.verify_email_action))
    }

    fun register(email: String, password: String) {
        startRegistration(email, password)
        val code = MailpitCodeFetcher.awaitCode(email) { tap(string(R.string.register_action)) }
        verifyEmail(code)
        waitForVault()
    }

    fun login(email: String, password: String) {
        waitForText(string(R.string.login_title))
        type(string(R.string.field_email), email)
        type(string(R.string.field_master_password), password)
        tap(string(R.string.login_action))
    }

    fun loginToVault(email: String, password: String) {
        login(email, password)
        waitForVault()
    }

    fun logout() {
        openSettings()
        tap(string(R.string.action_logout))
        tapInDialog(string(R.string.action_logout))
        waitForText(string(R.string.login_title))
    }

    fun lockNow() {
        openSettings()
        tap(string(R.string.settings_lock_now))
        waitForText(string(R.string.unlock_title))
    }

    fun unlock(password: String) {
        type(string(R.string.field_master_password), password)
        tap(string(R.string.unlock_action))
        waitForVault()
    }

    fun waitForVault() = waitFor(hasText(string(R.string.nav_vault)) and hasClickAction())

    fun openSettings() {
        tap(string(R.string.nav_settings))
        waitForText(string(R.string.settings_profile))
    }

    fun chooseSetting(title: String, option: String) {
        tap(title)
        tapInDialog(option)
        waitUntilGone(isDialog())
    }

    fun openVault() {
        tap(string(R.string.nav_vault))
        waitForVaultList()
    }

    // endregion

    // region Vault

    fun addItem(name: String, username: String, password: String) {
        tap(string(R.string.nav_add))
        waitForText(string(R.string.editor_add_title))
        type(string(R.string.field_name) + " *", name)
        type(string(R.string.field_username), username)
        type(string(R.string.field_password), password)
        tap(string(R.string.action_save))
        waitUntilGone(hasText(string(R.string.editor_add_title)))
        waitForVaultList()
        waitFor(hasText(name) and hasClickAction())
    }

    private fun waitForVaultList() = waitFor(hasContentDescription(string(R.string.vault_sort)))

    fun waitForSync() = waitUntilGone(hasContentDescription(string(R.string.vault_pending_sync)))

    fun openItem(name: String) {
        tap(name)
        waitForText(string(R.string.detail_password))
    }

    fun changeUsernameOfOpenItem(username: String) {
        tapIcon(string(R.string.action_edit))
        waitForText(string(R.string.editor_edit_title))
        type(string(R.string.field_username), username)
        tap(string(R.string.action_save))
        waitUntilGone(hasText(string(R.string.editor_edit_title)))
        waitForText(username)
    }

    fun removeOpenItem() {
        tapIcon(string(R.string.action_remove))
        tapInDialog(string(R.string.action_remove))
        waitForVaultList()
    }

    // endregion

    // region Two-factor authentication

    fun openAuthenticatorEnrollment(): TotpParameters {
        openSettings()
        tap(string(R.string.two_factor_totp))
        waitForText(string(R.string.totp_enroll_title))

        val secret = dialogTexts().single { text -> BASE32_SECRET.matches(text) }
        return TotpParameters.parse(secret)
            ?: throw IllegalStateException("The setup key $secret is not a valid TOTP secret.")
    }

    fun confirmAuthenticatorEnrollment(parameters: TotpParameters): Pair<Authenticator, List<String>> {
        val now = Instant.now().epochSecond
        type(string(R.string.field_code), parameters.codeAt(now))
        tapInDialog(string(R.string.enroll_confirm))

        return Authenticator(
            parameters,
            now / parameters.periodSeconds
        ) to acknowledgeRecoveryCodes().also {
            waitFor(hasText(string(R.string.two_factor_totp)) and isOn())
        }
    }

    fun enableAuthenticator() = confirmAuthenticatorEnrollment(openAuthenticatorEnrollment())

    fun disableAuthenticator() {
        openSettings()
        tap(string(R.string.two_factor_totp))
        waitForText(string(R.string.two_factor_disable_title, string(R.string.two_factor_totp)))
        tapInDialog(string(R.string.two_factor_disable_action))
        waitFor(hasText(string(R.string.two_factor_totp)) and isOff())
    }

    fun openEmailEnrollment(email: String): String {
        openSettings()
        val code = MailpitCodeFetcher.awaitCode(email) { tap(string(R.string.two_factor_email)) }
        waitForText(string(R.string.email_enroll_title))
        return code
    }

    fun confirmEmailEnrollment(code: String): List<String> {
        type(string(R.string.field_code), code)
        tapInDialog(string(R.string.enroll_confirm))
        return acknowledgeRecoveryCodes().also {
            waitFor(hasText(string(R.string.two_factor_email)) and isOn())
        }
    }

    private fun acknowledgeRecoveryCodes(): List<String> {
        waitForText(string(R.string.recovery_codes_title))
        val codes = dialogTexts().filter { text -> RECOVERY_CODE.matches(text) }
        tapInDialog(string(R.string.recovery_codes_done))
        waitUntilGone(hasText(string(R.string.recovery_codes_title)))
        return codes
    }

    fun loginWithSecondFactor(email: String, password: String) {
        login(email, password)
        waitForSecondFactor()
    }

    fun waitForSecondFactor() = waitForText(string(R.string.second_factor_title))

    fun submitSecondFactor(code: String) {
        type(string(R.string.field_code), code)
        tap(string(R.string.second_factor_authenticate_action))
    }

    // endregion

    companion object {
        const val LOG_TAG = "E2E"
        val NETWORK_TIMEOUT = 15.seconds.inWholeMilliseconds
        val UI_TIMEOUT = 15.seconds.inWholeMilliseconds

        private val BASE32_SECRET = Regex("[A-Z2-7]{16,}=*")
        private val RECOVERY_CODE = Regex("[A-Z0-9]{8}")
    }
}
