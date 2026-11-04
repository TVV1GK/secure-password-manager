package hu.urvdvy.secure_password_manager.dtos.twofactor;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record TwoFactorSettingsResponse(

        boolean totp,
        boolean email,
        boolean mailingEnabled,
        boolean recovery,
        long recoveryCodesRemaining
) {
    public boolean emailUsable() {
        return email && mailingEnabled;
    }

    public boolean anyEnabled() {
        return totp || emailUsable() || recovery;
    }

    public boolean anyEnrolled() {
        return totp || email || recovery;
    }
}
