package hu.urvdvy.android.secure_password_manager.e2e

import dagger.hilt.android.testing.HiltAndroidTest
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.e2e.support.EndToEndTest
import hu.urvdvy.android.secure_password_manager.e2e.support.MailpitCodeFetcher
import hu.urvdvy.android.secure_password_manager.e2e.support.plural
import hu.urvdvy.android.secure_password_manager.e2e.support.string
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

@HiltAndroidTest
class TwoFactorEndToEndTest : EndToEndTest() {

    @Test
    fun checksAuthenticatorForms() {
        registerAccountAndLogin()

        val codeField = string(R.string.field_code)
        val turnOn = string(R.string.enroll_confirm)
        val authenticate = string(R.string.second_factor_authenticate_action)

        val parameters = app.openAuthenticatorEnrollment()
        assertFalse(app.isEnabledInDialog(turnOn))
        app.type(codeField, "1a2-b 3")
        assertEquals("123", app.valueOf(codeField))
        assertFalse(app.isEnabledInDialog(turnOn))
        app.type(codeField, "1234567")
        assertEquals("123456", app.valueOf(codeField))
        assertTrue(app.isEnabledInDialog(turnOn))

        app.type(codeField, wrongDigitOnlyCode(parameters.codeAt(Instant.now().epochSecond)))
        app.tapInDialog(turnOn)
        app.waitForText(TOTP_MISMATCH, substring = true)
        assertTrue(app.isShown(string(R.string.totp_enroll_title)))

        val (authenticator, recoveryCodes) = app.confirmAuthenticatorEnrollment(parameters)
        assertEquals(RECOVERY_CODE_COUNT, recoveryCodes.size)

        app.logout()
        app.loginWithSecondFactor(EMAIL, PASSWORD)

        assertFalse(app.isEnabled(authenticate))
        app.type(codeField, "   ")
        assertFalse(app.isEnabled(authenticate))
        app.type(codeField, "123456")
        assertTrue(app.isEnabled(authenticate))

        app.tap(string(R.string.method_recovery))
        app.waitForText(string(R.string.second_factor_recovery_hint))
        assertEquals("", app.valueOf(codeField))
        assertFalse(app.isEnabled(authenticate))
        app.tap(string(R.string.method_totp))
        app.waitForText(string(R.string.second_factor_totp_hint))

        app.submitSecondFactor(wrongDigitOnlyCode(authenticator.freshCode()))
        app.waitForText(TOTP_MISMATCH, substring = true)
        assertTrue(app.isShown(string(R.string.second_factor_title)))

        app.type(codeField, "")
        assertFalse(app.isEnabled(authenticate))
        assertFalse(app.isShown(TOTP_MISMATCH, substring = true))

        app.submitSecondFactor(authenticator.freshCode())
        app.waitForVault()
    }

    @Test
    fun logsInWithARecoveryCodeOnlyOnce() {
        registerAccountAndLogin()

        val (_, recoveryCodes) = app.enableAuthenticator()
        assertEquals(RECOVERY_CODE_COUNT, recoveryCodes.size)
        app.logout()

        app.loginWithSecondFactor(EMAIL, PASSWORD)
        app.tap(string(R.string.method_recovery))
        app.submitSecondFactor(recoveryCodes.first())
        app.waitForVault()

        app.openSettings()
        app.waitForText(plural(R.plurals.two_factor_recovery_remaining, RECOVERY_CODE_COUNT - 1))
        app.logout()

        app.loginWithSecondFactor(EMAIL, PASSWORD)
        app.tap(string(R.string.method_recovery))
        app.submitSecondFactor(recoveryCodes.first())
        app.waitForText(RECOVERY_CODE_ALREADY_USED, substring = true)
        assertTrue(app.isShown(string(R.string.second_factor_title)))

        app.submitSecondFactor(recoveryCodes[1])
        app.waitForVault()
    }

    @Test
    fun checksEmailForms() {
        registerAccountAndLogin()

        val codeField = string(R.string.field_code)
        val turnOn = string(R.string.enroll_confirm)
        val authenticate = string(R.string.second_factor_authenticate_action)

        val enrollmentCode = app.openEmailEnrollment(EMAIL)
        assertFalse(app.isEnabledInDialog(turnOn))
        app.type(codeField, "1a2-b 3")
        assertEquals("123", app.valueOf(codeField))
        assertFalse(app.isEnabledInDialog(turnOn))
        app.type(codeField, "1234567")
        assertEquals("123456", app.valueOf(codeField))
        assertTrue(app.isEnabledInDialog(turnOn))

        app.type(codeField, wrongDigitOnlyCode(enrollmentCode))
        app.tapInDialog(turnOn)
        app.waitForText(INVALID_CODE, substring = true)
        assertTrue(app.isShown(string(R.string.email_enroll_title)))

        app.confirmEmailEnrollment(enrollmentCode)

        app.logout()
        app.loginWithSecondFactor(EMAIL, PASSWORD)

        assertTrue(app.isShown(string(R.string.second_factor_email_hint, EMAIL)))
        val code = MailpitCodeFetcher.awaitCode(EMAIL) {
            app.tap(string(R.string.second_factor_email_send))
        }
        app.waitForText(string(R.string.email_enroll_body, EMAIL))

        assertFalse(app.isEnabled(authenticate))
        app.type(codeField, "1a2-b 3")
        assertEquals("123", app.valueOf(codeField))
        assertFalse(app.isEnabled(authenticate))
        app.type(codeField, "1234567")
        assertEquals("123456", app.valueOf(codeField))
        assertTrue(app.isEnabled(authenticate))

        app.submitSecondFactor(wrongDigitOnlyCode(code))
        app.waitForText(INVALID_CODE, substring = true)
        assertTrue(app.isShown(string(R.string.second_factor_title)))

        app.submitSecondFactor(code)
        app.waitForVault()
    }

    @Test
    fun logsInWithoutTheSecondFactorAfterTurningItOff() {
        registerAccountAndLogin()

        val (authenticator, _) = app.enableAuthenticator()
        app.logout()
        app.loginWithSecondFactor(EMAIL, PASSWORD)
        app.submitSecondFactor(authenticator.freshCode())
        app.waitForVault()

        app.disableAuthenticator()
        app.logout()

        app.loginToVault(EMAIL, PASSWORD)
        assertFalse(app.isShown(string(R.string.second_factor_title)))
    }

    @Test
    fun cancelsTheSecondFactorAndReturnsToLogin() {
        registerAccountAndLogin()

        app.enableAuthenticator()
        app.logout()
        app.loginWithSecondFactor(EMAIL, PASSWORD)

        app.tap(string(R.string.action_cancel))

        app.waitForText(string(R.string.login_title))
    }
}
