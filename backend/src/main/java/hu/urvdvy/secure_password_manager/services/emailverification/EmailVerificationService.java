package hu.urvdvy.secure_password_manager.services.emailverification;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;

public interface EmailVerificationService {

    String TOKEN_HEADER = "X-SPM-Email-Verification-Token";

    void require(String email, EmailVerificationPurpose purpose);

    EmailVerificationToken requestCode(String rawToken);

    EmailVerificationToken verify(String rawToken, String code);

    void deleteExpiredTokensAndCodes();
}
