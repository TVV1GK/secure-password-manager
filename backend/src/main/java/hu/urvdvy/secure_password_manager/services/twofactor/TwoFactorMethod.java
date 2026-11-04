package hu.urvdvy.secure_password_manager.services.twofactor;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptPolicy;

public interface TwoFactorMethod {

    String getMethodName();

    boolean isEnabled(Account account);

    default boolean isEnrolled(Account account) {
        return isEnabled(account);
    }

    default boolean canBeDisabled() {
        return true;
    }

    TwoFactorVerificationResult verify(Account account, String code);

    void disable(Account account);

    String getDisabledMessage();

    String getCodeReusedMessage();

    String getCodeMismatchMessage();

    default boolean supportsChallenge() {
        return false;
    }

    default Object sendChallenge(Account account) {
        throw new UnsupportedOperationException(
                getMethodName() + " does not support sending a challenge to the account.");
    }

    default TwoFactorAttemptPolicy getAttemptPolicy() {
        return null;
    }
}
