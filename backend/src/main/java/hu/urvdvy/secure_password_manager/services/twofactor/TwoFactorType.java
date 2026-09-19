package hu.urvdvy.secure_password_manager.services.twofactor;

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
}
