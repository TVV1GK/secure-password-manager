package hu.urvdvy.android.secure_password_manager.core.crypto

import java.security.SecureRandom
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class PasswordGenerator @Inject constructor(
    private val secureRandom: SecureRandom,
) {

    fun generate(length: Int, includeSpecialCharacters: Boolean): String {
        require(length in MIN_LENGTH..MAX_LENGTH) {
            "The length must be between $MIN_LENGTH and $MAX_LENGTH."
        }

        val classes = buildList {
            add(LOWERCASE)
            add(UPPERCASE)
            add(DIGITS)
            if (includeSpecialCharacters) add(SPECIAL)
        }
        val alphabet = classes.joinToString(separator = "")

        val password = CharArray(length) { alphabet[secureRandom.nextInt(alphabet.length)] }

        val positions = (0 until length).toMutableList()
        for (characterClass in classes) {
            val position = positions.removeAt(secureRandom.nextInt(positions.size))
            password[position] = characterClass[secureRandom.nextInt(characterClass.length)]
        }

        return String(password).also { password.fill('\u0000') }
    }

    companion object {
        const val MIN_LENGTH = 8
        const val MAX_LENGTH = 32
        const val DEFAULT_LENGTH = 12

        private const val LOWERCASE = "abcdefghijklmnopqrstuvwxyz"
        private const val UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        private const val DIGITS = "0123456789"
        private const val SPECIAL = "~^!%/=()[]$<>#&@{},.-?:_;+*"
    }
}
