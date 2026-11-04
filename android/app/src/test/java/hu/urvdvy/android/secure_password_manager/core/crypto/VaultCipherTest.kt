package hu.urvdvy.android.secure_password_manager.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64

class VaultCipherTest {

    private val secureRandom = SecureRandom()
    private val cipher = VaultCipher(secureRandom)
    private val key = ByteArray(32).also(secureRandom::nextBytes)
    private val plaintext = """{"name":"Example"}""".toByteArray(StandardCharsets.UTF_8)

    @Test
    fun decryptsWhatItEncrypted() {
        val envelope = cipher.encrypt(key, plaintext, ITEM_ID)

        assertArrayEquals(plaintext, cipher.decrypt(key, envelope, ITEM_ID))
    }

    @Test
    fun prefixesTheCiphertextWithANonceAndAppendsATag() {
        val envelope = Base64.getDecoder().decode(cipher.encrypt(key, plaintext, ITEM_ID))

        assertEquals(NONCE_BYTES + plaintext.size + TAG_BYTES, envelope.size)
    }

    @Test
    fun usesAFreshNonceForEveryEncryption() {
        val first = cipher.encrypt(key, plaintext, ITEM_ID)
        val second = cipher.encrypt(key, plaintext, ITEM_ID)

        assertNotEquals(first, second)
        assertNotEquals(
            Base64.getDecoder().decode(first).copyOf(NONCE_BYTES).toList(),
            Base64.getDecoder().decode(second).copyOf(NONCE_BYTES).toList(),
        )
    }

    @Test
    fun rejectsADifferentKey() {
        val envelope = cipher.encrypt(key, plaintext, ITEM_ID)
        val otherKey = ByteArray(32).also(secureRandom::nextBytes)

        assertNull(cipher.decrypt(otherKey, envelope, ITEM_ID))
    }

    @Test
    fun rejectsADifferentAssociatedData() {
        val envelope = cipher.encrypt(key, plaintext, ITEM_ID)

        assertNull(cipher.decrypt(key, envelope, "another-item"))
    }

    @Test
    fun rejectsAnEnvelopeShorterThanNonceAndTag() {
        val tooShort = ByteArray(NONCE_BYTES + TAG_BYTES - 1)

        assertNull(cipher.decrypt(key, Base64.getEncoder().encodeToString(tooShort), ITEM_ID))
    }

    @Test
    fun rejectsInvalidBase64() {
        assertNull(cipher.decrypt(key, "not base64!", ITEM_ID))
    }

    private companion object {
        const val ITEM_ID = "00000000-0000-0000-0000-00000000"
        const val NONCE_BYTES = 12
        const val TAG_BYTES = 16
    }
}
