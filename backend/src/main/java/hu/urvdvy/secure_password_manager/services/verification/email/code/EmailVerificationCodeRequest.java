package hu.urvdvy.secure_password_manager.services.verification.email.code;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationCodeProperties;
import hu.urvdvy.secure_password_manager.services.verification.VerificationRequest;

public record EmailVerificationCodeRequest(

        EmailVerificationCodeService method,
        EmailVerificationCodeProperties properties
) implements VerificationRequest<EmailVerificationCodeProperties> {
}
