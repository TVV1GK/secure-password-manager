package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;
import java.util.Set;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.verification.HumanVerificationRequiredResponse;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

public class HumanVerificationRequiredException extends ApiException {

    private final String verificationToken;
    private final Set<String> verificationMethods;

    public HumanVerificationRequiredException(
            String verificationToken,
            Set<String> verificationMethods,
            LocalizationService ls) {
        super(HttpStatus.UNPROCESSABLE_CONTENT, ls.t("error.verification.required"));
        this.verificationToken = verificationToken;
        this.verificationMethods = verificationMethods;
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new HumanVerificationRequiredResponse(
                timestamp, getStatus().value(), getMessage(), verificationToken, verificationMethods);
    }
}
