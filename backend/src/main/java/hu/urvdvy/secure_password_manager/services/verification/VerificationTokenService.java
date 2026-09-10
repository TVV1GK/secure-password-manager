package hu.urvdvy.secure_password_manager.services.verification;

import java.util.List;

import hu.urvdvy.secure_password_manager.entities.VerificationToken;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;
import hu.urvdvy.secure_password_manager.exceptions.AllMethodsDisabledException;

public interface VerificationTokenService {

    String issueToken(
            String accessKey,
            List<? extends VerificationRequest<?>> verifications)
            throws AllMethodsDisabledException;

    VerificationToken requireNonExpiredToken(String rawToken) throws IllegalStateException;

    VerificationTokenMethod requireNonExpiredTokenMethod(
            String rawToken,
            String methodName)
            throws IllegalStateException;

    List<VerificationTokenMethod> requireAllNonExpiredTokenMethods(String rawToken) throws IllegalStateException;

    VerificationTokenMethod markVerified(String rawToken, String methodName) throws IllegalStateException;
}
