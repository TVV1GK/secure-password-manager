package hu.urvdvy.secure_password_manager.services.verification.email;

import hu.urvdvy.secure_password_manager.services.verification.VerificationRequest;

public record EmailVerificationRequest(

        EmailVerifierService method,
        EmailProperties properties
) implements VerificationRequest<EmailProperties> {
}
