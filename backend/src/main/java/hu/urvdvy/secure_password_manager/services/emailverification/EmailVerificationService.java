package hu.urvdvy.secure_password_manager.services.emailverification;

import java.util.List;

import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationServiceImpl.IssuedToken;

public interface EmailVerificationService {

    public static final String TOKEN_HEADER = "X-SPM-Email-Verification-Token";
    public static final int CODE_LENGTH = 6;
    public static final int TOKEN_BYTES = 32;

    void require(String email, EmailVerificationPurpose purpose);

    void requireConsume(String email, EmailVerificationPurpose purpose);

    IssuedToken issueToken(String email, EmailVerificationPurpose purpose);

    void requestCode(String rawToken);

    void verify(String rawToken, String code);

    List<EmailVerificationToken> updateAllBySessionId(String oldSessionId, String newSessionId);

    void deleteAllBySessionId(String sessionId);

    void deleteAllBySessionIdAndPurpose(String sessionId, EmailVerificationPurpose purpose);

    boolean isEnabled();
}
