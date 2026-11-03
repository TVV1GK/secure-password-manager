package hu.urvdvy.secure_password_manager.dtos.twofactor;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record TotpEnrollmentResponse(

        String secret,
        String provisioningUri,
        int digits,
        int periodSeconds
) {
}
