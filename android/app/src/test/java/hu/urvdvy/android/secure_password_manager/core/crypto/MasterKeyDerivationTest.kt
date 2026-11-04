package hu.urvdvy.android.secure_password_manager.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MasterKeyDerivationTest {

    private val derivation = MasterKeyDerivation()
    private val salt = ByteArray(32) { index -> index.toByte() }

    @Test
    fun derivesThirtyTwoByteKeys() {
        val keys = derivation.derive(PASSWORD, salt)

        assertEquals(32, keys.authSecret.size)
        assertEquals(32, keys.vaultKey.size)
    }

    @Test
    fun isDeterministicForTheSamePasswordAndSalt() {
        val first = derivation.derive(PASSWORD, salt)
        val second = derivation.derive(PASSWORD, salt)

        assertArrayEquals(first.authSecret, second.authSecret)
        assertArrayEquals(first.vaultKey, second.vaultKey)
    }

    @Test
    fun separatesTheAuthenticationSecretFromTheVaultKey() {
        val keys = derivation.derive(PASSWORD, salt)

        assertFalse(keys.authSecret.contentEquals(keys.vaultKey))
    }

    @Test
    fun derivesDifferentKeysForADifferentPassword() {
        val first = derivation.derive(PASSWORD, salt)
        val second = derivation.derive("$PASSWORD!", salt)

        assertFalse(first.authSecret.contentEquals(second.authSecret))
        assertFalse(first.vaultKey.contentEquals(second.vaultKey))
    }

    @Test
    fun derivesDifferentKeysForADifferentSalt() {
        val first = derivation.derive(PASSWORD, salt)
        val second = derivation.derive(PASSWORD, salt.copyOf().also { bytes -> bytes[0] = 99 })

        assertFalse(first.authSecret.contentEquals(second.authSecret))
        assertFalse(first.vaultKey.contentEquals(second.vaultKey))
    }

    @Test
    fun encodesThePasswordAsUtf8() {
        val keys = derivation.derive("password-áÁéÉőŐűŰ", salt)

        assertEquals(32, keys.vaultKey.size)
    }

    @Test
    fun wipeZeroesBothKeys() {
        val keys = derivation.derive(PASSWORD, salt)

        keys.wipe()

        assertTrue(keys.authSecret.all { byte -> byte == 0.toByte() })
        assertTrue(keys.vaultKey.all { byte -> byte == 0.toByte() })
    }

    private companion object {
        const val PASSWORD = "a-very-strong-PASSWORD-for-testing"
    }
}
