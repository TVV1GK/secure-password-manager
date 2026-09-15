package hu.urvdvy.secure_password_manager.services.twofactor.totp;

public record TotpEnrollment(

        String secret,
        String provisioningUri
) {
}
