package hu.urvdvy.secure_password_manager.services.twofactor;

import java.io.Serializable;

import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;

public record PendingTwoFactorAuthentication(

        AccountPrincipal principal,
        String serverEvidenceM2
) implements Serializable {

    public static final String SESSION_ATTRIBUTE = "spm.login.pendingTwoFactor";
}
