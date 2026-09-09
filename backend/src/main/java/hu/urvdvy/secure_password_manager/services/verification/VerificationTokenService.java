package hu.urvdvy.secure_password_manager.services.verification;

import java.util.List;

import hu.urvdvy.secure_password_manager.entities.VerificationToken;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;

public interface VerificationTokenService {

    String issueToken(
            String accessKey,
            List<? extends VerificationRequest<?>> verifications);

    VerificationToken requireNonExpiredToken(String rawToken);

    VerificationTokenMethod requireNonExpiredTokenMethod(
            String rawToken,
            String methodName);

    List<VerificationTokenMethod> requireAllNonExpiredTokenMethods(String rawToken);

    void markVerified(String rawToken, String methodName);
}
