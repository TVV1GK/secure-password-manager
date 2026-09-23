package hu.urvdvy.secure_password_manager.services.emailverification;

import java.util.List;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;

public interface EmailVerificationService {

    public static final String TOKEN_HEADER = "X-SPM-Email-Verification-Token";

    void require(String email, EmailVerificationPurpose purpose);

    EmailVerificationToken requestCode(String rawToken);

    EmailVerificationToken verify(String rawToken, String code);

    List<EmailVerificationToken> updateAllBySessionId(String oldSessionId, String newSessionId);

    void deleteAllBySessionId(String sessionId);
}
