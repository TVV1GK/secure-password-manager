package hu.urvdvy.secure_password_manager.services.verification.email.code;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationCodeProperties;
import hu.urvdvy.secure_password_manager.services.verification.HumanVerificationMethod;

public abstract class EmailVerificationCodeService extends HumanVerificationMethod<EmailVerificationCodeProperties> {

    public static final String METHOD_NAME = "email-verification-code";

    public abstract void requestCode(String rawToken);

    public abstract void validateCode(String rawToken, String code);

    public abstract void deleteExpiredCodes();
}
