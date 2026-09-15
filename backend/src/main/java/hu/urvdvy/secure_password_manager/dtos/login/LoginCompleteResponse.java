package hu.urvdvy.secure_password_manager.dtos.login;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;

public record LoginCompleteResponse(

		String serverEvidenceMessage,
		boolean twoFactorRequired,
		TwoFactorSettingsResponse twoFactor
) {
}
