package hu.urvdvy.secure_password_manager.helpers;

import java.math.BigInteger;

import lombok.NoArgsConstructor;

@NoArgsConstructor(access = lombok.AccessLevel.PRIVATE)
public final class HexUtil {

    public static String toHex(BigInteger value) {
        return value == null ? null : value.toString(16);
    }

    public static BigInteger fromHex(String hex) {
        try {
            return hex == null ? null : new BigInteger(hex, 16);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
