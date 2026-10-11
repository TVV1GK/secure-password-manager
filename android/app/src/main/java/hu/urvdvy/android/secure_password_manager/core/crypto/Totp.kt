package hu.urvdvy.android.secure_password_manager.core.crypto

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator
import org.bouncycastle.util.encoders.Base32
import java.net.URI
import java.net.URLDecoder
import java.time.Duration
import java.time.Instant
import java.util.Locale
import javax.crypto.spec.SecretKeySpec

enum class TotpAlgorithm(val uriName: String, internal val macName: String) {
    SHA1("SHA1", "HmacSHA1"),
    SHA256("SHA256", "HmacSHA256"),
    SHA512("SHA512", "HmacSHA512"),
}

class TotpParameters(
    secret: ByteArray,
    algorithm: TotpAlgorithm = TotpAlgorithm.SHA1,
    digits: Int = 6,
    val periodSeconds: Int = 30,
) {

    private val generator = TimeBasedOneTimePasswordGenerator(
        Duration.ofSeconds(periodSeconds.toLong()),
        digits,
        algorithm.macName,
    )
    private val key = SecretKeySpec(secret, algorithm.macName)

    fun codeAt(epochSeconds: Long): String =
        generator.generateOneTimePasswordString(
            key,
            Instant.ofEpochSecond(epochSeconds),
            Locale.ROOT
        )

    fun secondsRemaining(epochSeconds: Long): Int =
        periodSeconds - (epochSeconds % periodSeconds).toInt()

    companion object {
        private val SEPARATORS = Regex("[\\s-]")

        fun parse(input: String): TotpParameters? =
            input.trim().takeIf { trimmed -> trimmed.isNotEmpty() }?.let { trimmed ->
                if (trimmed.startsWith("otpauth://", ignoreCase = true)) {
                    parseUri(trimmed)
                } else {
                    parseSecret(trimmed)
                }
            }

        private fun parseSecret(secret: String): TotpParameters? =
            decodeSecret(secret)?.let(::TotpParameters)

        private fun decodeSecret(input: String): ByteArray? =
            input.replace(SEPARATORS, "").trimEnd('=').uppercase(Locale.ROOT)
                .takeIf { normalized -> normalized.isNotEmpty() }
                ?.let { normalized ->
                    (normalized + "=".repeat((8 - normalized.length % 8) % 8)).let { padded ->
                        runCatching {
                            Base32.decode(padded).takeIf { bytes -> bytes.isNotEmpty() }
                        }.getOrNull()
                    }
                }

        private fun parseUri(value: String): TotpParameters? {
            val uri = runCatching {
                URI(value)
            }.getOrNull()
                ?.takeIf { uri -> uri.host.equals("totp", ignoreCase = true) }
                ?: return null

            val query = uri.rawQuery.orEmpty()
                .split('&')
                .filter { pair -> pair.isNotEmpty() }
                .associate { pair ->
                    val key = pair.substringBefore('=').lowercase(Locale.ROOT)
                    key to URLDecoder.decode(pair.substringAfter('=', ""), "UTF-8")
                }

            val secret = query["secret"]?.let(::decodeSecret) ?: return null
            val algorithm = query["algorithm"]
                ?.let { name ->
                    TotpAlgorithm.entries.firstOrNull { algorithm ->
                        algorithm.uriName.equals(
                            name,
                            ignoreCase = true
                        )
                    }
                }
                ?: if (query.containsKey("algorithm")) return null else TotpAlgorithm.SHA1
            val digits = query["digits"]?.toIntOrNull() ?: 6
            val period = query["period"]?.toIntOrNull() ?: 30
            if (digits !in 6..8 || period !in 1..300) {
                return null
            }
            return TotpParameters(secret, algorithm, digits, period)
        }
    }
}
