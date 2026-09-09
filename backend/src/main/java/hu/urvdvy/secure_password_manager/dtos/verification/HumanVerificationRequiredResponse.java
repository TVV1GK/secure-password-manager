package hu.urvdvy.secure_password_manager.dtos.verification;

import java.time.Instant;
import java.util.Set;

public record HumanVerificationRequiredResponse(

        Instant timestamp,
        int status,
        String error,
        String verificationToken,
        Set<String> verificationMethods
) {
}
