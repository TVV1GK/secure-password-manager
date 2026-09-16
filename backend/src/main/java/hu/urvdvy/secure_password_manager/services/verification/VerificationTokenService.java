package hu.urvdvy.secure_password_manager.services.verification;

import java.util.List;

import hu.urvdvy.secure_password_manager.entities.VerificationToken;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;
import hu.urvdvy.secure_password_manager.exceptions.AllMethodsDisabledException;
import jakarta.persistence.EntityNotFoundException;

public interface VerificationTokenService {

    String issueToken(
            String accessKey,
            List<? extends VerificationRequest<?>> verifications)
            throws AllMethodsDisabledException;

    VerificationToken requireNonExpiredToken(String rawToken) throws EntityNotFoundException;

    VerificationTokenMethod requireNonExpiredTokenMethod(
            String rawToken,
            String methodName)
            throws EntityNotFoundException;

    List<VerificationTokenMethod> requireAllNonExpiredTokenMethods(String rawToken) throws EntityNotFoundException;

    VerificationTokenMethod markVerified(String rawToken, String methodName) throws EntityNotFoundException;

    void deleteExpiredTokens();
}
