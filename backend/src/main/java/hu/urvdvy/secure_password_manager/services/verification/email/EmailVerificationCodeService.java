package hu.urvdvy.secure_password_manager.services.verification.email;

public interface EmailVerificationCodeService {

    void requestCode(String rawToken);

    void validateCode(String rawToken, String code);
}
