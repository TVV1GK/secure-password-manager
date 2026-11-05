package hu.urvdvy.android.secure_password_manager.e2e

import dagger.hilt.android.testing.HiltAndroidTest
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.e2e.support.EndToEndTest
import hu.urvdvy.android.secure_password_manager.e2e.support.MailpitCodeFetcher
import hu.urvdvy.android.secure_password_manager.e2e.support.string
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.UUID
import kotlin.time.Duration.Companion.seconds

@HiltAndroidTest
class RegistrationEndToEndTest : EndToEndTest() {

    private val email = "e2e-${UUID.randomUUID()}@example.com"

    private fun assertNoErrors(vararg fields: String) = fields.forEach { field ->
        assertFalse(app.hasError(field))
    }

    @Test
    fun registrationVerifiesTheEmailAndPassword() {
        val emailField = string(R.string.field_email)
        val passwordField = string(R.string.field_master_password)
        val confirmationField = string(R.string.field_confirm_password)
        val register = string(R.string.register_action)

        app.tap(string(R.string.login_create_account))
        app.waitForText(string(R.string.register_subtitle))

        assertFalse(app.isEnabled(register))
        app.type(emailField, "not-an-email")
        assertFalse(app.isEnabled(register))
        app.type(passwordField, "short")
        assertFalse(app.isEnabled(register))
        app.type(confirmationField, "different")
        assertTrue(app.isEnabled(register))

        assertNoErrors(emailField, passwordField, confirmationField)

        app.tap(register)
        assertFalse(app.isShown(string(R.string.verify_email_title)))
        assertTrue(app.hasError(emailField))
        assertTrue(app.isShown(string(R.string.register_email_invalid)))
        assertTrue(app.hasError(passwordField))
        assertTrue(app.hasError(confirmationField))
        assertTrue(app.isShown(string(R.string.register_password_mismatch)))

        app.type(emailField, email)
        assertFalse(app.hasError(emailField))
        assertFalse(app.isShown(string(R.string.register_email_invalid)))

        app.type(passwordField, PASSWORD)
        assertFalse(app.hasError(passwordField))
        assertTrue(app.hasError(confirmationField))

        app.type(confirmationField, PASSWORD)
        assertNoErrors(emailField, passwordField, confirmationField)
        assertFalse(app.isShown(string(R.string.register_password_mismatch)))

        listOf(emailField to email, passwordField to PASSWORD, confirmationField to PASSWORD)
            .forEach { (field, value) ->
                app.type(field, "")
                assertFalse(app.isEnabled(register))
                app.type(field, value)
                assertTrue(app.isEnabled(register))
            }

        app.tap(register)
        app.waitForText(string(R.string.verify_email_title))
    }

    @Test
    fun rejectsAWrongVerificationCodeAndAcceptsTheRightOne() {
        app.startRegistration(email, PASSWORD)
        val code = MailpitCodeFetcher.awaitCode(email) { app.tap(string(R.string.register_action)) }
        val wrongCode = if (code == "0".repeat(code.length)) {
            "1".repeat(code.length)
        } else {
            "0".repeat(code.length)
        }

        val codeField = string(R.string.field_code)
        val verify = string(R.string.verify_email_action)
        app.waitForText(string(R.string.verify_email_title))
        assertFalse(app.isEnabled(verify))

        app.type(codeField, "1a2-b 3")
        assertEquals("123", app.valueOf(codeField))
        assertFalse(app.isEnabled(verify))
        app.type(codeField, "abcdef")
        assertEquals("", app.valueOf(codeField))
        assertFalse(app.isEnabled(verify))
        app.type(codeField, "12345")
        assertFalse(app.isEnabled(verify))
        app.type(codeField, "1234567")
        assertEquals("123456", app.valueOf(codeField))
        assertTrue(app.isEnabled(verify))

        app.verifyEmail(wrongCode)
        app.waitForText(INVALID_CODE, substring = true)
        assertTrue(app.isShown(string(R.string.verify_email_title)))

        app.verifyEmail(code)
        app.waitForVault()
    }

    @Test
    fun resendsTheVerificationCode() {
        app.startRegistration(email, PASSWORD)
        MailpitCodeFetcher.awaitCode(email) { app.tap(string(R.string.register_action)) }
        app.waitForText(string(R.string.verify_email_title))

        Thread.sleep(RESEND_COOLDOWN_MILLIS)
        val resent = MailpitCodeFetcher.awaitCode(email) { app.tap(string(R.string.resend_code)) }
        app.waitForText(string(R.string.code_sent, email))

        app.verifyEmail(resent)
        app.waitForVault()
    }

    @Test
    fun registersAnotherAccountAfterLogout() {
        app.register(email, PASSWORD)
        app.logout()

        app.tap(string(R.string.login_create_account))
        app.waitForText(string(R.string.register_subtitle))
        listOf(
            R.string.field_email,
            R.string.field_master_password,
            R.string.field_confirm_password,
        ).forEach { label ->
            assertEquals("", app.valueOf(string(label)))
        }
        app.tap(string(R.string.register_have_account))

        val otherEmail = "e2e-${UUID.randomUUID()}@example.com"
        app.register(otherEmail, PASSWORD)

        app.openSettings()
        app.waitForText(otherEmail)
        assertFalse(app.isShown(email))
    }

    private companion object {
        const val PASSWORD = "a-very-strong-PASSWORD-for-testing"
        const val INVALID_CODE = "The email verification code is invalid or expired."
        val RESEND_COOLDOWN_MILLIS = 31.seconds.inWholeMilliseconds
    }
}
