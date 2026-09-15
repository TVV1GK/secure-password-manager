package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpEnrollmentResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import jakarta.servlet.http.HttpServletRequest;

public interface TotpService {

    TotpEnrollmentResponse beginEnrollment(HttpServletRequest httpRequest);

    TwoFactorRecoveryCodesResponse confirmEnrollment(String code, HttpServletRequest httpRequest);
}
