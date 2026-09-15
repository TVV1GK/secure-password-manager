package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import java.util.Locale;
import java.util.Objects;

import org.bouncycastle.util.encoders.Base32;
import org.bouncycastle.util.encoders.DecoderException;

import lombok.NoArgsConstructor;

@NoArgsConstructor(access = lombok.AccessLevel.PRIVATE)
public final class Base32Preprocessor {

    private static final String PADDING = "=";

    public static String encode(byte[] bytes) {
        Objects.requireNonNull(bytes, "Bytes to encode must not be null.");

        return Base32.toBase32String(bytes);
    }

    public static byte[] decode(String encoded) {
        String padded = pad(normalize(encoded));
        try {
            return Base32.decode(padded);
        } catch (DecoderException e) {
            throw new IllegalArgumentException(
                    "Text to decode is not valid RFC 4648 Base32: " + e.getMessage(), e);
        }
    }

    public static byte[] decodeStrict(String encoded) {
        String normalized = normalize(encoded);
        int remainder = normalized.length() % 8;
        if (remainder == 1 || remainder == 3 || remainder == 6) {
            throw new IllegalArgumentException("Text to decode has an impossible RFC 4648 Base32 length.");
        }

        byte[] decoded = decode(normalized);
        if (!encode(decoded).replace(PADDING, "").equals(normalized)) {
            throw new IllegalArgumentException("Text to decode is not canonical RFC 4648 Base32.");
        }

        return decoded;
    }

    private static String pad(String normalized) {
        int padCount = (8 - normalized.length() % 8) % 8;
        return normalized + PADDING.repeat(padCount);
    }

    private static String normalize(String encoded) {
        Objects.requireNonNull(encoded, "Text to decode must not be null.");

        return encoded.replace(PADDING, "")
                .replaceAll("\\s", "")
                .toUpperCase(Locale.ROOT);
    }
}
