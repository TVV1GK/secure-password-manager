package hu.urvdvy.secure_password_manager.services.twofactor.email;

import hu.urvdvy.secure_password_manager.dtos.twofactor.EmailTwoFactorTokenResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;

public interface EmailTwoFactorService {

    EmailTwoFactorTokenResponse beginEnrollment();

    TwoFactorRecoveryCodesResponse confirmEnrollment();
}
