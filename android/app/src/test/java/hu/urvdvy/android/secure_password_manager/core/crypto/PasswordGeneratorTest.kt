package hu.urvdvy.android.secure_password_manager.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class PasswordGeneratorTest {

    private val generator = PasswordGenerator(SecureRandom())

    private fun String.hasLowercase() = any { char -> char in LOWERCASE }
    private fun String.hasUppercase() = any { char -> char in UPPERCASE }
    private fun String.hasDigit() = any { char -> char in DIGITS }
    private fun String.hasSpecial() = any { char -> char in SPECIAL }

    @Test
    fun generatesPasswordsOfTheRequestedLength() {
        for (length in PasswordGenerator.MIN_LENGTH..PasswordGenerator.MAX_LENGTH) {
            assertEquals(length, generator.generate(length, includeSpecialCharacters = true).length)
            assertEquals(
                length,
                generator.generate(length, includeSpecialCharacters = false).length
            )
        }
    }

    @Test
    fun rejectsLengthsBelowTheMinimum() {
        assertThrows(IllegalArgumentException::class.java) {
            generator.generate(PasswordGenerator.MIN_LENGTH - 1, includeSpecialCharacters = true)
        }
    }

    @Test
    fun rejectsLengthsAboveTheMaximum() {
        assertThrows(IllegalArgumentException::class.java) {
            generator.generate(PasswordGenerator.MAX_LENGTH + 1, includeSpecialCharacters = true)
        }
    }

    @Test
    fun alwaysContainsEveryCharacterClassWithSpecialCharacters() {
        repeat(ITERATIONS) {
            val password =
                generator.generate(PasswordGenerator.MIN_LENGTH, includeSpecialCharacters = true)
            assertTrue(password, password.hasLowercase())
            assertTrue(password, password.hasUppercase())
            assertTrue(password, password.hasDigit())
            assertTrue(password, password.hasSpecial())
        }
    }

    @Test
    fun alwaysContainsEveryCharacterClassWithoutSpecialCharacters() {
        repeat(ITERATIONS) {
            val password =
                generator.generate(PasswordGenerator.MIN_LENGTH, includeSpecialCharacters = false)
            assertTrue(password, password.hasLowercase())
            assertTrue(password, password.hasUppercase())
            assertTrue(password, password.hasDigit())
            assertFalse(password, password.hasSpecial())
        }
    }

    @OptIn(ExperimentalStdlibApi::class)
    @Test
    fun generatesDifferentPasswordsOnEachCall() {
        val list = MutableList(ITERATIONS) {
            generator.generate(PasswordGenerator.MAX_LENGTH, includeSpecialCharacters = true)
        }
        assertTrue(list.allDistinct())
    }

    private companion object {
        const val ITERATIONS = 500
        val LOWERCASE = PasswordGenerator::class.java
            .getDeclaredField("LOWERCASE")
            .apply { isAccessible = true }
            .get(null) as String
        val UPPERCASE = PasswordGenerator::class.java
            .getDeclaredField("UPPERCASE")
            .apply { isAccessible = true }
            .get(null) as String
        val DIGITS = PasswordGenerator::class.java
            .getDeclaredField("DIGITS")
            .apply { isAccessible = true }
            .get(null) as String
        val SPECIAL = PasswordGenerator::class.java
            .getDeclaredField("SPECIAL")
            .apply { isAccessible = true }
            .get(null) as String
    }
}
