package hu.urvdvy.secure_password_manager.dtos.twofactor;

import java.util.List;

public record TwoFactorRecoveryCodesResponse(

        List<String> recoveryCodes
) {
}
