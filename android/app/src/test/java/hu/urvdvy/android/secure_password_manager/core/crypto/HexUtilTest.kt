package hu.urvdvy.android.secure_password_manager.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.math.BigInteger

class HexUtilTest {

    // region toHex

    @Test
    fun toHexPadsToTheWidthWithLeadingZeros() {
        assertEquals("0000abcdef", HexUtil.toHex(BigInteger("abcdef", 16), 10))
        assertEquals("0000000000", HexUtil.toHex(BigInteger.ZERO, 10))
    }

    @Test
    fun toHexKeepsAValueThatAlreadyHasTheWidth() {
        assertEquals("abcdef", HexUtil.toHex(BigInteger("abcDEF", 16), 6))
    }

    @Test
    fun toHexRejectsAValueWiderThanTheWidth() {
        assertThrows(IllegalArgumentException::class.java) {
            HexUtil.toHex(BigInteger("abcdef", 16), 3)
        }
    }

    @Test
    fun toHexRejectsNegativeValues() {
        assertThrows(IllegalArgumentException::class.java) {
            HexUtil.toHex(BigInteger("-abcdef", 16), 10)
        }
    }

    // endregion

    // region toBigInteger

    @Test
    fun toBigIntegerDecodesHexadecimal() {
        assertEquals(HexUtil.toBigInteger("abcDEF"), BigInteger("11259375"))
    }

    @Test
    fun toBigIntegerIgnoresLeadingZeros() {
        assertEquals(HexUtil.toBigInteger("0000abcdef"), BigInteger("11259375"))
    }

    @Test
    fun toBigIntegerRejectsSignedHexadecimal() {
        assertThrows(IllegalArgumentException::class.java) { HexUtil.toBigInteger("-abcdef") }
    }

    @Test
    fun toBigIntegerRejectsInvalidHexadecimal() {
        for (hex in listOf("", "xyz", "abc def", "abc-def")) {
            assertThrows(hex, IllegalArgumentException::class.java) {
                HexUtil.toBigInteger(hex)
            }
        }
    }

    // endregion
}
