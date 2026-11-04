package hu.urvdvy.android.secure_password_manager.core.crypto

import org.bouncycastle.util.encoders.Base32
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.charset.StandardCharsets

class TotpTest {

    private val sha1Secret = "12345678901234567890".toByteArray(StandardCharsets.UTF_8)
    private val sha256Secret =
        "12345678901234567890123456789012".toByteArray(StandardCharsets.UTF_8)
    private val sha512Secret =
        "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(
            StandardCharsets.UTF_8
        )

    private val sha1SecretBase32 = Base32.toBase32String(sha1Secret)

    @Test
    fun generatesCodesWithDifferentAlgorithms() {
        val totpSha1 = TotpParameters(sha1Secret, TotpAlgorithm.SHA1, digits = 6)
        assertEquals("755224", totpSha1.codeAt(1))
        val totpSha256 = TotpParameters(sha256Secret, TotpAlgorithm.SHA256, digits = 7)
        assertEquals("8920136", totpSha256.codeAt(1))
        val totpSha512 = TotpParameters(sha512Secret, TotpAlgorithm.SHA512, digits = 8)
        assertEquals("53550594", totpSha512.codeAt(1))
    }

    @Test
    fun defaultsToSixDigitSha1Codes() {
        assertEquals("755224", TotpParameters(sha1Secret).codeAt(1))
    }

    @Test
    fun keepsTheCodeStableWithinAPeriod() {
        val totp = TotpParameters(sha1Secret)

        assertEquals(totp.codeAt(30), totp.codeAt(45))
    }

    @Test
    fun countsTheSecondsRemainingInThePeriod() {
        val totp = TotpParameters(sha1Secret)

        assertEquals(30, totp.secondsRemaining(0))
        assertEquals(1, totp.secondsRemaining(59))
        assertEquals(30, totp.secondsRemaining(60))
        assertEquals(20, TotpParameters(sha1Secret, periodSeconds = 60).secondsRemaining(40))
    }

    @Test
    fun parsesABareBase32Secret() {
        assertEquals("755224", TotpParameters.parse(sha1SecretBase32)!!.codeAt(1))
    }

    @Test
    fun parsesALowercaseSecretWithSeparatorsAndWithoutPadding() {
        val formatted = sha1SecretBase32.lowercase().chunked(4).joinToString(" ")
        val dashed = sha1SecretBase32.chunked(4).joinToString("-")

        assertEquals("755224", TotpParameters.parse("  $formatted  ")!!.codeAt(1))
        assertEquals("755224", TotpParameters.parse(dashed)!!.codeAt(1))
        assertEquals("755224", TotpParameters.parse(sha1SecretBase32.trimEnd('='))!!.codeAt(1))
    }

    @Test
    fun parsesAnOtpauthUriWithDefaults() {
        val totp =
            TotpParameters.parse("otpauth://totp/Example:test@example.com?secret=$sha1SecretBase32&issuer=Example")

        assertNotNull(totp)
        assertEquals("755224", totp!!.codeAt(1))
        assertEquals(30, totp.periodSeconds)
    }

    @Test
    fun parsesAnOtpauthUriWithAllParameters() {
        val secret = Base32.toBase32String(sha256Secret)
        val totp =
            TotpParameters.parse("OTPAUTH://TOTP/Example?SECRET=$secret&algorithm=sha256&digits=7&period=30")

        assertEquals("8920136", totp!!.codeAt(1))
    }

    @Test
    fun parsesAnOtpauthUriWithACustomPeriod() {
        val totp = TotpParameters.parse("otpauth://totp/Example?secret=$sha1SecretBase32&period=60")

        assertEquals(60, totp!!.periodSeconds)
        assertEquals("755224", totp.codeAt(59))
    }

    @Test
    fun parsesAPercentEncodedSecret() {
        val totp = TotpParameters.parse(
            "otpauth://totp/Example?secret=${
                sha1SecretBase32.chunked(4).joinToString("%20")
            }"
        )

        assertEquals("755224", totp!!.codeAt(1))
    }

    @Test
    fun rejectsBlankInput() {
        assertNull(TotpParameters.parse(""))
        assertNull(TotpParameters.parse("   "))
        assertNull(TotpParameters.parse("===="))
    }

    @Test
    fun rejectsASecretThatIsNotBase32() {
        assertNull(TotpParameters.parse("not base32!"))
        assertNull(TotpParameters.parse("0189"))
    }

    @Test
    fun rejectsAUriWithoutASecret() {
        assertNull(TotpParameters.parse("otpauth://totp/Example?issuer=Example"))
        assertNull(TotpParameters.parse("otpauth://totp/Example?secret="))
    }

    @Test
    fun rejectsAnUnknownAlgorithm() {
        assertNull(TotpParameters.parse("otpauth://totp/Example?secret=$sha1SecretBase32&algorithm=unknown"))
        assertNull(TotpParameters.parse("otpauth://totp/Example?secret=$sha1SecretBase32&algorithm="))
    }

    @Test
    fun rejectsOutOfRangeDigits() {
        assertNull(TotpParameters.parse("otpauth://totp/Example?secret=$sha1SecretBase32&digits=5"))
        assertNull(TotpParameters.parse("otpauth://totp/Example?secret=$sha1SecretBase32&digits=9"))
    }

    @Test
    fun rejectsOutOfRangePeriods() {
        assertNull(TotpParameters.parse("otpauth://totp/Example?secret=$sha1SecretBase32&period=0"))
        assertNull(TotpParameters.parse("otpauth://totp/Example?secret=$sha1SecretBase32&period=301"))
    }

    @Test
    fun rejectsAMalformedUri() {
        assertNull(TotpParameters.parse("otpauth://totp/Exa mple?secret=$sha1SecretBase32"))
    }
}
