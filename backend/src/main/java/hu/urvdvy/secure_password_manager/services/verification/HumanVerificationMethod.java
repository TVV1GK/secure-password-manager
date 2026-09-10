package hu.urvdvy.secure_password_manager.services.verification;

import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;

public interface HumanVerificationMethod<T> {

    boolean isEnabled();

    String getMethodName();

    void createVerificationEntry(VerificationTokenMethod tokenMethod, T properties);

    void validateAfterVerification(VerificationTokenMethod tokenMethod, T properties);
}
