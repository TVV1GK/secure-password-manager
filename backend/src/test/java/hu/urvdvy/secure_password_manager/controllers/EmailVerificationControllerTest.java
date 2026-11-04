package hu.urvdvy.secure_password_manager.controllers;

import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mail.MailSendException;

import hu.urvdvy.secure_password_manager.configurations.properties.EmailVerificationProperties;
import hu.urvdvy.secure_password_manager.dtos.emailverification.EmailVerificationCodeCooldownResponse;
import hu.urvdvy.secure_password_manager.dtos.emailverification.EmailVerificationCodeRequest;
import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import hu.urvdvy.secure_password_manager.testsupport.EmailVerificationTokenIssuer;
import jakarta.mail.internet.MimeMessage;

public class EmailVerificationControllerTest extends ApiTestBase {

    private static final String CODE = "1".repeat(EmailVerificationService.CODE_LENGTH);
    private static final String WRONG_CODE = "2".repeat(EmailVerificationService.CODE_LENGTH);

    private static final String ALREADY_VERIFIED = "The email address has already been verified.";
    private static final String TOKEN_INVALID_OR_EXPIRED = "The email verification token is invalid or expired.";
    private static final String DIFFERENT_SESSION = "The email verification token was issued for a different session.";
    private static final String SENDING_FAILED = "Failed to send verification code email.";
    private static final String SERVICE_UNAVAILABLE = "The email verification service is unavailable.";
    private static final String CODE_INVALID_OR_EXPIRED = "The email verification code is invalid or expired.";

    @Autowired
    private EmailVerificationTokenIssuer tokenIssuer;

    @Autowired
    private EmailVerificationProperties emailVerificationProperties;

    private static String requestCodeUrl(String token) {
        return "/api/v1/auth/email-verification/" + token + "/request-code";
    }

    private static String verifyUrl(String token) {
        return "/api/v1/auth/email-verification/" + token + "/verify";
    }

    private static Map<String, String> codeRequest(String code) {
        return Map.of(EmailVerificationCodeRequest.Fields.code, code);
    }

    private String issueToken(ApiClient client, String email, boolean verified) {
        return tokenIssuer.issueToken(sessionIdOf(client), email, EmailVerificationPurpose.REGISTRATION, verified);
    }

    private String issueToken(ApiClient client, String email) {
        return issueToken(client, email, false);
    }

    private String issueTokenWithCode(ApiClient client, String email, String code) {
        String rawToken = issueToken(client, email);
        tokenIssuer.issueCode(email, code);
        return rawToken;
    }

    @Nested
    public class RequestCode {

        @Test
        public void sendsACodeToTheEmailAddressOfTheToken() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);

            client.post(requestCodeUrl(token)).andExpect(status().isOk());

            assertEquals(1, sentMailCount());
            lastSentCode(EMAIL);
        }

        @Test
        public void loggedInClientsCanRequestACodeForTheirOwnToken() throws Exception {
            createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String token = issueToken(client, EMAIL);

            client.post(requestCodeUrl(token)).andExpect(status().isOk());

            assertEquals(1, sentMailCount());
            lastSentCode(EMAIL);
        }

        @Test
        public void sendsANewCodeOnceTheCooldownHasPassed() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);
            jdbcTemplate.update(
                    "UPDATE email_verification_codes SET created_at = ? WHERE email = ?",
                    Timestamp.from(Instant.now()
                            .minus(emailVerificationProperties.codeCooldown())
                            .minusSeconds(1)),
                    EMAIL);

            client.post(requestCodeUrl(token)).andExpect(status().isOk());

            assertEquals(1, sentMailCount());
        }

        @Test
        public void rejectsANewCodeWhileTheLastOneIsOnCooldown() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);

            client.post(requestCodeUrl(token))
                    .andExpect(status().isTooManyRequests())
                    .andExpect(jsonPath("$." + EmailVerificationCodeCooldownResponse.Fields.retryAfterMilliseconds,
                            notNullValue()));

            assertNoMailSent();
        }

        @Test
        public void rejectsAnAlreadyVerifiedToken() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL, true);

            client.post(requestCodeUrl(token))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_VERIFIED));

            assertNoMailSent();
        }

        @Test
        public void rejectsAnUnknownToken() throws Exception {
            client().post(requestCodeUrl("unknown-token"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(TOKEN_INVALID_OR_EXPIRED));
        }

        @Test
        public void rejectsATokenOfAnotherSession() throws Exception {
            String token = issueToken(clientWithSession(), EMAIL);

            client().post(requestCodeUrl(token))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(DIFFERENT_SESSION));

            assertNoMailSent();
        }

        @Test
        public void failsWhenTheEmailCannotBeSent() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);
            doThrow(new MailSendException("The SMTP server is down.")).when(mailSender).send(any(MimeMessage.class));

            client.post(requestCodeUrl(token))
                    .andExpect(status().isInternalServerError())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(SENDING_FAILED));
        }

        @Test
        public void isUnavailableWhileMailingIsDisabled() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);
            disableMailing();

            client.post(requestCodeUrl(token))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(SERVICE_UNAVAILABLE));
        }
    }

    @Nested
    public class Verify {

        @Test
        public void verifiesTheEmailAddressWithTheCode() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);

            client.post(verifyUrl(token), codeRequest(CODE)).andExpect(status().isOk());

            assertTrue(tokenIssuer.isVerified(token));
            client.post(verifyUrl(token), codeRequest(CODE))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_VERIFIED));
        }

        @Test
        public void verifiesTheEmailAddressWithTheCodeSentByRequestCode() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);
            client.post(requestCodeUrl(token)).andExpect(status().isOk());

            client.post(verifyUrl(token), codeRequest(lastSentCode(EMAIL))).andExpect(status().isOk());

            assertTrue(tokenIssuer.isVerified(token));
        }

        @Test
        public void loggedInClientsCanVerifyTheirOwnToken() throws Exception {
            createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String token = issueTokenWithCode(client, EMAIL, CODE);

            client.post(verifyUrl(token), codeRequest(CODE)).andExpect(status().isOk());
        }

        @Test
        public void rejectsAWrongCode() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);

            client.post(verifyUrl(token), codeRequest(WRONG_CODE))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(CODE_INVALID_OR_EXPIRED));

            assertFalse(tokenIssuer.isVerified(token));
        }

        @Test
        public void cancelsTheVerificationAfterTooManyWrongCodes() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);
            for (int i = 1; i < emailVerificationProperties.tokenMaxAttempts(); i++) {
                client.post(verifyUrl(token), codeRequest(WRONG_CODE)).andExpect(status().isBadRequest());
            }

            client.post(verifyUrl(token), codeRequest(WRONG_CODE)).andExpect(status().isTooManyRequests());

            client.post(verifyUrl(token), codeRequest(CODE)).andExpect(status().isForbidden());
        }

        @Test
        public void rejectsAnUnknownToken() throws Exception {
            client().post(verifyUrl("unknown-token"), codeRequest(CODE)).andExpect(status().isForbidden());
        }

        @Test
        public void rejectsATokenOfAnotherSession() throws Exception {
            String token = issueTokenWithCode(clientWithSession(), EMAIL, CODE);

            client().post(verifyUrl(token), codeRequest(CODE))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(DIFFERENT_SESSION));

            assertFalse(tokenIssuer.isVerified(token));
        }

        @Test
        public void rejectsAnAlreadyVerifiedToken() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL, true);

            client.post(verifyUrl(token), codeRequest(CODE))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_VERIFIED));
        }

        @Test
        public void validatesTheRequest() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);
            StringBuilder sb = new StringBuilder(CODE);
            sb.setCharAt(0, 'a');
            String wrongCode = sb.toString();

            client.post(verifyUrl(token), codeRequest(wrongCode))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + EmailVerificationCodeRequest.Fields.code, notNullValue()));

            client.post(verifyUrl(token), Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + EmailVerificationCodeRequest.Fields.code, notNullValue()));
        }

        @Test
        public void isUnavailableWhileMailingIsDisabled() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);
            disableMailing();

            client.post(verifyUrl(token), codeRequest(CODE)).andExpect(status().isServiceUnavailable());
        }
    }
}
