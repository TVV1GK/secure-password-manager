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
import hu.urvdvy.secure_password_manager.entities.EmailVerificationCode;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationCodeRepository;
import hu.urvdvy.secure_password_manager.repositories.EmailVerificationTokenRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import jakarta.mail.internet.MimeMessage;

public class EmailVerificationControllerTest extends ApiTestBase {

    private static final String CODE = "123456";
    private static final String WRONG_CODE = "654321";

    @Autowired
    private EmailVerificationTokenRepository emailVerificationTokenRepository;

    @Autowired
    private EmailVerificationCodeRepository emailVerificationCodeRepository;

    @Autowired
    private SecretGeneratorService secretGeneratorService;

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

    private String issueToken(ApiClient client, String email, boolean verified) throws Exception {
        String sessionId = sessionIdOf(client);
        String rawToken = secretGeneratorService.generateEncodedSecret(EmailVerificationService.TOKEN_BYTES);

        emailVerificationTokenRepository.save(EmailVerificationToken.builder()
                .email(email)
                .purpose(EmailVerificationPurpose.REGISTRATION)
                .tokenHash(secretGeneratorService.hash(rawToken))
                .sessionId(sessionId)
                .isVerified(verified)
                .expiresAt(Instant.now().plus(emailVerificationProperties.tokenTtl()))
                .build());

        return rawToken;
    }

    private String issueToken(ApiClient client, String email) throws Exception {
        return issueToken(client, email, false);
    }

    private String issueTokenWithCode(ApiClient client, String email, String code) throws Exception {
        String rawToken = issueToken(client, email);

        emailVerificationCodeRepository.save(EmailVerificationCode.builder()
                .email(email)
                .codeHash(secretGeneratorService.hashKeyed(code))
                .expiresAt(Instant.now().plus(emailVerificationProperties.codeTtl()))
                .build());

        return rawToken;
    }

    private boolean isVerified(String rawToken) {
        return transactionTemplate.execute(_ -> emailVerificationTokenRepository
                .findByTokenHashAndExpiresAtAfter(secretGeneratorService.hash(rawToken), Instant.now())
                .orElseThrow()
                .isVerified());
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
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error)
                            .value("The email address has already been verified."));

            assertNoMailSent();
        }

        @Test
        public void rejectsAnUnknownToken() throws Exception {
            client().post(requestCodeUrl("unknown-token"))
                    .andExpect(status().isForbidden())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error)
                            .value("The email verification token is invalid or expired."));
        }

        @Test
        public void rejectsATokenOfAnotherSession() throws Exception {
            String token = issueToken(clientWithSession(), EMAIL);

            client().post(requestCodeUrl(token))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(
                            "The email verification token was issued for a different session."));

            assertNoMailSent();
        }

        @Test
        public void failsWhenTheEmailCannotBeSent() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);
            doThrow(new MailSendException("The SMTP server is down.")).when(mailSender).send(any(MimeMessage.class));

            client.post(requestCodeUrl(token))
                    .andExpect(status().isInternalServerError())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error)
                            .value("Failed to send verification code email."));
        }

        @Test
        public void isUnavailableWhileMailingIsDisabled() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);
            disableMailing();

            client.post(requestCodeUrl(token))
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error)
                            .value("The email verification service is unavailable."));
        }
    }

    @Nested
    public class Verify {

        @Test
        public void verifiesTheEmailAddressWithTheCode() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);

            client.post(verifyUrl(token), codeRequest(CODE)).andExpect(status().isOk());

            assertTrue(isVerified(token));
            client.post(verifyUrl(token), codeRequest(CODE))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error)
                            .value("The email address has already been verified."));
        }

        @Test
        public void verifiesTheEmailAddressWithTheCodeSentByRequestCode() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);
            client.post(requestCodeUrl(token)).andExpect(status().isOk());

            client.post(verifyUrl(token), codeRequest(lastSentCode(EMAIL))).andExpect(status().isOk());

            assertTrue(isVerified(token));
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
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error)
                            .value("The email verification code is invalid or expired."));

            assertFalse(isVerified(token));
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
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(
                            "The email verification token was issued for a different session."));

            assertFalse(isVerified(token));
        }

        @Test
        public void rejectsAnAlreadyVerifiedToken() throws Exception {
            ApiClient client = clientWithSession();

            String sessionId = sessionIdOf(client);
            String token = secretGeneratorService.generateEncodedSecret(EmailVerificationService.TOKEN_BYTES);
            emailVerificationTokenRepository.save(EmailVerificationToken.builder()
                    .email(EMAIL)
                    .purpose(EmailVerificationPurpose.REGISTRATION)
                    .tokenHash(secretGeneratorService.hash(token))
                    .sessionId(sessionId)
                    .isVerified(true)
                    .expiresAt(Instant.now().plus(emailVerificationProperties.tokenTtl()))
                    .build());

            client.post(verifyUrl(token), codeRequest(CODE))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error)
                            .value("The email address has already been verified."));
        }

        @Test
        public void validatesTheCode() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueTokenWithCode(client, EMAIL, CODE);

            client.post(verifyUrl(token), codeRequest("12ab56"))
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
