package hu.urvdvy.secure_password_manager.services.twofactor;

import java.util.Arrays;
import java.util.Locale;

public enum TwoFactorType {

    TOTP("totp"),
    RECOVERY_CODE("recovery-code");

    private final String value;

    TwoFactorType(String value) {
        this.value = value;
    }

    public String value() {
        return value;
    }

    public static TwoFactorType fromValue(String value) {
        if (value == null) {
            return null;
        }

        String normalized = value.trim().toLowerCase(Locale.ROOT);
        return Arrays.stream(values())
                .filter(type -> type.value.equals(normalized))
                .findFirst()
                .orElse(null);
    }
}
