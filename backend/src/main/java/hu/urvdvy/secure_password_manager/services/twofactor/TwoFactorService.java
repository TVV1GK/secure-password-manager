package hu.urvdvy.secure_password_manager.services.twofactor;

import java.util.List;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorVerificationResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public interface TwoFactorService {

    TwoFactorSettingsResponse settings(Account account);

    List<String> syncTwoFactorState(Account account);

    TwoFactorVerificationResponse verifyPendingLogin(
            String type,
            String code,
            HttpServletRequest request,
            HttpServletResponse response);

    TwoFactorRecoveryCodesResponse regenerateRecoveryCodes(String type, String code);

    void disableAll(String type, String code);
}
