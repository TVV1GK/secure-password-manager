package hu.urvdvy.secure_password_manager.exceptions;

import java.time.Instant;

import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.dtos.verification.EmailVerificationRequiredResponse;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;

public class EmailVerificationRequiredException extends ApiException {

    private final String verificationToken;
    private final EmailVerificationPurpose purpose;

    public EmailVerificationRequiredException(
            String reason,
            String verificationToken,
            EmailVerificationPurpose purpose) {
        super(HttpStatus.UNPROCESSABLE_CONTENT, reason);
        this.verificationToken = verificationToken;
        this.purpose = purpose;
    }

    @Override
    public Object toResponseBody(Instant timestamp, Throwable cause) {
        return new EmailVerificationRequiredResponse(
                timestamp, getStatusCode().value(), getReason(), verificationToken, purpose);
    }
}
