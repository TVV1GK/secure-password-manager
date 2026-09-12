package hu.urvdvy.secure_password_manager.services.verification.email.code;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationCodeProperties;
import hu.urvdvy.secure_password_manager.services.verification.HumanVerificationMethod;

public interface EmailVerificationCodeService extends HumanVerificationMethod<EmailVerificationCodeProperties> {

    public static final String METHOD_NAME = "email-verification-code";

    void requestCode(String rawToken);

    void validateCode(String rawToken, String code);
}
