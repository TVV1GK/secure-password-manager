package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.emailverification.EmailVerificationRequiredResponse;

public class EmailVerificationRequiredException extends ApiException {

    private final String verificationToken;

    public EmailVerificationRequiredException(
            String reason,
            String verificationToken) {
        super(HttpStatus.UNPROCESSABLE_CONTENT, reason);
        this.verificationToken = verificationToken;
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new EmailVerificationRequiredResponse(
                timestamp, getStatusCode().value(), getReason(), verificationToken);
    }
}
