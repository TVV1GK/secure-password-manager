package hu.urvdvy.secure_password_manager.services.verification;

import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;

public abstract class HumanVerificationMethod<T> {

    public abstract boolean isEnabled();

    public abstract String getMethodName();

    public void onTokenMethodCreation(VerificationTokenMethod tokenMethod, T properties) {
    }

    public void onSuccessfulVerification(VerificationTokenMethod tokenMethod, T properties) {
    }
}
