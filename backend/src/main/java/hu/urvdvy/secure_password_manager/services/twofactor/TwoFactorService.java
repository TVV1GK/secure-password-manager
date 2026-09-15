package hu.urvdvy.secure_password_manager.services.twofactor;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;

public interface TwoFactorService {

    TwoFactorSettingsResponse settings(Account account);

    void syncEnabledState(Account account);

    TwoFactorRecoveryCodesResponse regenerateRecoveryCodes(String type, String code);

    void disableAll(String type, String code);
}
