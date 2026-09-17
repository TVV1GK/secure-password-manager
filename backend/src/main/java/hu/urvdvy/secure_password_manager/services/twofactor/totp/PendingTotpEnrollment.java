package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import java.io.Serializable;

public record PendingTotpEnrollment(

        String encryptedSecret
) implements Serializable {

    public static final String SESSION_ATTRIBUTE = "spm.twoFactor.totp.pendingEnrollment";
}
