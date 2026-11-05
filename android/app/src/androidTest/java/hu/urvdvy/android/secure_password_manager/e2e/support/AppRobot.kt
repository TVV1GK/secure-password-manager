package hu.urvdvy.android.secure_password_manager.e2e.support

import android.util.Log
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteraction
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isDialog
import androidx.compose.ui.test.isRoot
import androidx.compose.ui.test.junit4.ComposeTestRule
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.printToLog
import androidx.test.espresso.Espresso
import hu.urvdvy.android.secure_password_manager.R
import kotlin.time.Duration.Companion.seconds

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

    fun isShown(text: String) = rule.onAllNodes(hasText(text)).fetchSemanticsNodes().isNotEmpty()

    fun isEnabled(text: String) =
        awaitNode(hasText(text) and hasClickAction() and !inDialog).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.Disabled) == null

    fun hasError(label: String) =
        awaitNode(field(label)).fetchSemanticsNode().config.contains(SemanticsProperties.Error)

    fun valueOf(label: String) =
        awaitNode(field(label)).fetchSemanticsNode()
            .config.getOrNull(SemanticsProperties.EditableText)?.text.orEmpty()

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

    fun tapInDialog(text: String) =
        awaitNode(hasText(text) and hasClickAction() and inDialog).scrolledIntoView().performClick()

    private fun awaitNode(matcher: SemanticsMatcher): SemanticsNodeInteraction {
        waitFor(matcher, UI_TIMEOUT)
        return rule.onNode(matcher)
    }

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

    fun logout() {
        openSettings()
        tap(string(R.string.action_logout))
        tapInDialog(string(R.string.action_logout))
        waitForText(string(R.string.login_title))
    }

    fun waitForVault() = waitFor(hasText(string(R.string.nav_vault)) and hasClickAction())

    fun openSettings() {
        tap(string(R.string.nav_settings))
        waitForText(string(R.string.settings_profile))
    }

    // endregion

    companion object {
        const val LOG_TAG = "E2E"
        val NETWORK_TIMEOUT = 15.seconds.inWholeMilliseconds
        val UI_TIMEOUT = 15.seconds.inWholeMilliseconds
    }
}
