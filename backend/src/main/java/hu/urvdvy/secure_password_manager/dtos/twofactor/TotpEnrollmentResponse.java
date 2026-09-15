package hu.urvdvy.secure_password_manager.dtos.twofactor;

public record TotpEnrollmentResponse(

        String secret,
        String provisioningUri,
        int digits,
        int periodSeconds
) {
}
