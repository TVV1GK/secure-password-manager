package hu.urvdvy.android.secure_password_manager.core.crypto

import java.math.BigInteger

object HexUtil {

    private const val DIGITS = "0123456789abcdef"

    fun toHex(bytes: ByteArray): String = buildString(bytes.size * 2) {
        for (byte in bytes) {
            val value = byte.toInt() and 0xFF
            append(DIGITS[value ushr 4])
            append(DIGITS[value and 0x0F])
        }
    }

    fun toHex(value: BigInteger, width: Int): String {
        require(value.signum() >= 0) { "Only unsigned values can be hex encoded." }
        val hex = value.toString(16)
        require(hex.length <= width) { "The value does not fit into $width hex characters." }
        return hex.padStart(width, '0')
    }

    fun toBigInteger(hex: String): BigInteger {
        require(hex.isNotEmpty() && hex.all { char -> Character.digit(char, 16) >= 0 }) {
            "The string is not an unsigned hex number."
        }
        return BigInteger(hex, 16)
    }
}
