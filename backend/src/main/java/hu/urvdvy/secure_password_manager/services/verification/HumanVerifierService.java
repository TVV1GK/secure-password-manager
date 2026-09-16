package hu.urvdvy.secure_password_manager.services.verification;

import java.util.List;

public interface HumanVerifierService {

    <T> void requireVerified(
            String accessKey,
            VerificationRequest<T> verifications);

    void requireVerified(
            String accessKey,
            List<? extends VerificationRequest<?>> verifications);
}
