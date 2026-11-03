package hu.urvdvy.secure_password_manager.dtos.login;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record LoginCompleteResponse(

		String serverEvidenceMessage,
		boolean twoFactorRequired,
		TwoFactorSettingsResponse twoFactor
) {
}
