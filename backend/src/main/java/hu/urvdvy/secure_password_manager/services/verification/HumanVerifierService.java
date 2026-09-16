package hu.urvdvy.secure_password_manager.services.verification;

import java.util.List;

import jakarta.servlet.http.HttpServletRequest;

public interface HumanVerifierService {

    <T> void requireVerified(
            HttpServletRequest request,
            String accessKey,
            VerificationRequest<T> verifications);

    void requireVerified(
            HttpServletRequest request,
            String accessKey,
            List<? extends VerificationRequest<?>> verifications);
}
