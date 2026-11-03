package hu.urvdvy.secure_password_manager.dtos.twofactor;

import java.util.List;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record TwoFactorRecoveryCodesResponse(

        List<String> recoveryCodes
) {
}
