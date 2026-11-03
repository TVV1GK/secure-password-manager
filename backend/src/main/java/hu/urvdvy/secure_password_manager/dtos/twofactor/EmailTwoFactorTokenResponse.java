package hu.urvdvy.secure_password_manager.dtos.twofactor;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record EmailTwoFactorTokenResponse (

        String token
) {
}
