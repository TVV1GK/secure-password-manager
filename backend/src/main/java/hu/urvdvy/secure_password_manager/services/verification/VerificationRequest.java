package hu.urvdvy.secure_password_manager.services.verification;

public interface VerificationRequest<P> {

    HumanVerificationMethod<P> method();

    P properties();
}
