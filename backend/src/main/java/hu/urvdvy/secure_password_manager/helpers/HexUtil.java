package hu.urvdvy.secure_password_manager.helpers;

import java.math.BigInteger;

import lombok.NoArgsConstructor;

@NoArgsConstructor(access = lombok.AccessLevel.PRIVATE)
public final class HexUtil {

    public static String toHex(BigInteger value) {
        return value == null ? null : value.toString(16);
    }

    public static String toHex(BigInteger value, int width) {
        if (value == null || value.signum() < 0) {
            return null;
        }
        String hex = value.toString(16);
        if (hex.length() > width) {
            throw new IllegalArgumentException("The value does not fit into " + width + " hex characters.");
        }
        return "0".repeat(width - hex.length()) + hex;
    }

    public static BigInteger toBigInteger(String hex) {
        try {
            return hex == null ? null : new BigInteger(hex, 16);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
