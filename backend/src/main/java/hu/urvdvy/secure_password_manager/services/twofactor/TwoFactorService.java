package hu.urvdvy.secure_password_manager.services.twofactor;

import java.util.List;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;

public interface TwoFactorService {

    TwoFactorSettingsResponse currentSettings();

    TwoFactorSettingsResponse settings(Account account);

    List<String> syncRecoveryCodes(Account account, boolean shouldTryGenerate);

    void verifyPendingLogin(TwoFactorMethod method, String code);

    Object sendChallenge(TwoFactorMethod method);

    TwoFactorRecoveryCodesResponse regenerateRecoveryCodes();

    void disable(TwoFactorMethod method);
}
