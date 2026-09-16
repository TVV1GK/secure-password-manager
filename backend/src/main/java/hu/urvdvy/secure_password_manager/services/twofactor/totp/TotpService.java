package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpEnrollmentResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;

public interface TotpService {

    TotpEnrollmentResponse beginEnrollment();

    TwoFactorRecoveryCodesResponse confirmEnrollment(String code);
}
