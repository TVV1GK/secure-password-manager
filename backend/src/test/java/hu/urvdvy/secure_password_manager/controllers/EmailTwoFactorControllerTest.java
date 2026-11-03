package hu.urvdvy.secure_password_manager.controllers;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.EmailTwoFactorTokenResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import hu.urvdvy.secure_password_manager.testsupport.EmailVerificationTokenIssuer;

public class EmailTwoFactorControllerTest extends ApiTestBase {

    private static final String BEGIN_URL = "/api/v1/auth/2fa/email/enrollment";
    private static final String CONFIRM_URL = "/api/v1/auth/2fa/email/enrollment/confirm";

    private static final String ALREADY_ENABLED = "The email two-factor authentication is already enabled for this account.";
    private static final String SERVICE_UNAVAILABLE = "The email verification service is unavailable.";
    private static final String TOKEN_MISSING = "The email verification token is missing.";
    private static final String NOT_VERIFIED = "The email address has not been verified yet.";
    private static final String DIFFERENT_PURPOSE = "The email verification token was issued for a different purpose.";
    private static final String DIFFERENT_SESSION = "The email verification token was issued for a different session.";

    @Autowired
    private EmailVerificationTokenIssuer tokenIssuer;

    private String issueToken(ApiClient client, String email, EmailVerificationPurpose purpose, boolean verified) {
        return tokenIssuer.issueToken(sessionIdOf(client), email, purpose, verified);
    }

    private String issueToken(ApiClient client, String email) {
        return issueToken(client, email, EmailVerificationPurpose.TWO_FACTOR_ENROLLMENT, true);
    }

    private List<EmailVerificationToken> tokensOf(ApiClient client) {
        return tokenIssuer.tokensOfSession(sessionIdOf(client));
    }

    @Nested
    public class BeginEnrollment {

        @Test
        public void issuesAnEnrollmentTokenWithoutSendingACode() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);

            String token = client.json(client.post(BEGIN_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + EmailTwoFactorTokenResponse.Fields.token, notNullValue())))
                    .get(EmailTwoFactorTokenResponse.Fields.token).asString();

            List<EmailVerificationToken> tokens = tokensOf(client);
            assertEquals(1, tokens.size(), "Exactly one token must be issued for the session.");
            EmailVerificationToken savedToken = tokens.get(0);
            assertEquals(tokenIssuer.hashOf(token), savedToken.getTokenHash());
            assertEquals(EMAIL, savedToken.getEmail());
            assertEquals(EmailVerificationPurpose.TWO_FACTOR_ENROLLMENT, savedToken.getPurpose());
            assertFalse(savedToken.isVerified());

            assertNoMailSent();
            assertFalse(reload(account).isEmailTwoFactorEnabled());
        }

        @Test
        public void rejectsAnAccountWithEmailAlreadyEnabled() throws Exception {
            enableEmailTwoFactor(createAccount(EMAIL));
            ApiClient client = login(EMAIL);

            client.post(BEGIN_URL)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_ENABLED));

            assertTrue(tokensOf(client).isEmpty());
        }

        @Test
        public void isUnavailableWhileMailingIsDisabled() throws Exception {
            createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            disableMailing();

            client.post(BEGIN_URL)
                    .andExpect(status().isServiceUnavailable())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(SERVICE_UNAVAILABLE));

            assertTrue(tokensOf(client).isEmpty());
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotEnroll() throws Exception {
            enableTotp(createAccount(EMAIL));

            loginPending(EMAIL).post(BEGIN_URL).andExpect(status().isUnauthorized());
        }

        @Test
        public void anonymousClientsCannotEnroll() throws Exception {
            client().post(BEGIN_URL).andExpect(status().isUnauthorized());
        }
    }

    @Nested
    public class ConfirmEnrollment {

        @Test
        public void enablesEmailAndIssuesTheFirstRecoveryCodes() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String token = issueToken(client, EMAIL);

            client.postWithToken(CONFIRM_URL, token, Map.of())
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorRecoveryCodesResponse.Fields.recoveryCodes,
                            hasSize(RecoveryCodeService.RECOVERY_CODE_COUNT)));

            assertTrue(reload(account).isEmailTwoFactorEnabled());
            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT, recoveryCodeService.countRemaining(account));
            assertTrue(tokensOf(client).isEmpty(), "The enrollment token must be consumed.");
        }

        @Test
        public void keepsTheExistingRecoveryCodes() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            List<String> recoveryCodes = issueRecoveryCodes(account);
            ApiClient client = login(EMAIL);
            String token = issueToken(client, EMAIL);

            client.postWithToken(CONFIRM_URL, token, Map.of())
                    .andExpect(status().isOk())
                    .andExpect(content().string(""));

            assertTrue(reload(account).isEmailTwoFactorEnabled());
            assertEquals(recoveryCodes.size(), recoveryCodeService.countRemaining(account));
        }

        @Test
        public void requiresTheVerificationToken() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            issueToken(client, EMAIL);

            client.post(CONFIRM_URL)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(TOKEN_MISSING));

            assertFalse(reload(account).isEmailTwoFactorEnabled());
        }

        @Test
        public void requiresTheEmailAddressToBeVerified() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String token = issueToken(client, EMAIL, EmailVerificationPurpose.TWO_FACTOR_ENROLLMENT, false);

            client.postWithToken(CONFIRM_URL, token, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(NOT_VERIFIED));

            assertFalse(reload(account).isEmailTwoFactorEnabled());
        }

        @Test
        public void rejectsATokenIssuedForADifferentPurpose() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String token = issueToken(client, EMAIL, EmailVerificationPurpose.REGISTRATION, true);

            client.postWithToken(CONFIRM_URL, token, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(DIFFERENT_PURPOSE));

            assertFalse(reload(account).isEmailTwoFactorEnabled());
        }

        @Test
        public void rejectsATokenIssuedForADifferentSession() throws Exception {
            Account account = createAccount(EMAIL);
            String token = issueToken(login(EMAIL), EMAIL);

            login(EMAIL).postWithToken(CONFIRM_URL, token, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(DIFFERENT_SESSION));

            assertFalse(reload(account).isEmailTwoFactorEnabled());
        }

        @Test
        public void rejectsAnUnknownToken() throws Exception {
            createAccount(EMAIL);

            login(EMAIL).postWithToken(CONFIRM_URL, "unknown-token", Map.of())
                    .andExpect(status().isForbidden());
        }

        @Test
        public void rejectsAnAccountWithEmailAlreadyEnabled() throws Exception {
            enableEmailTwoFactor(createAccount(EMAIL));
            ApiClient client = login(EMAIL);
            String token = issueToken(client, EMAIL);

            client.postWithToken(CONFIRM_URL, token, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_ENABLED));

            assertEquals(1, tokensOf(client).size(), "The token must not be consumed.");
        }

        @Test
        public void isUnavailableWhileMailingIsDisabled() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String token = issueToken(client, EMAIL);
            disableMailing();

            client.postWithToken(CONFIRM_URL, token, Map.of())
                    .andExpect(status().isServiceUnavailable());

            assertFalse(reload(account).isEmailTwoFactorEnabled());
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotConfirm() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);
            String token = issueToken(client, EMAIL);

            client.postWithToken(CONFIRM_URL, token, Map.of()).andExpect(status().isUnauthorized());
        }

        @Test
        public void anonymousClientsCannotConfirm() throws Exception {
            client().post(CONFIRM_URL).andExpect(status().isUnauthorized());
        }
    }
}
