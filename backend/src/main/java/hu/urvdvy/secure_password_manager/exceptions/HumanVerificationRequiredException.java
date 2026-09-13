package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;
import java.util.Set;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.verification.HumanVerificationRequiredResponse;

public class HumanVerificationRequiredException extends ApiException {

    private final String verificationToken;
    private final Set<String> verificationMethods;

    public HumanVerificationRequiredException(
            String message,
            String verificationToken,
            Set<String> verificationMethods) {
        super(HttpStatus.UNPROCESSABLE_CONTENT, message);
        this.verificationToken = verificationToken;
        this.verificationMethods = verificationMethods;
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new HumanVerificationRequiredResponse(
                timestamp, getStatusCode().value(), getMessage(), verificationToken, verificationMethods);
    }
}
