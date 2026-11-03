package hu.urvdvy.secure_password_manager.dtos.twofactor;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record TwoFactorSettingsResponse(

        boolean totp,
        boolean email,
        boolean recovery,
        long recoveryCodesRemaining
) {
    public boolean anyEnabled() {
        return totp || email || recovery;
    }
}
