package hu.urvdvy.secure_password_manager.controllers;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.util.ReflectionTestUtils;

import hu.urvdvy.secure_password_manager.configurations.properties.TotpProperties;
import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpConfirmRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpEnrollmentResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.PendingTotpEnrollment;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.Rfc4648Base32;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeServiceImpl;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import tools.jackson.databind.JsonNode;

public class TotpControllerTest extends ApiTestBase {

    private static final String BEGIN_URL = "/api/v1/auth/2fa/totp/enrollment";
    private static final String CONFIRM_URL = "/api/v1/auth/2fa/totp/enrollment/confirm";

    private static final String TOTP_URI_ALGORITHM_NAME = (String) ReflectionTestUtils.getField(
            TotpCodeServiceImpl.class, TotpCodeServiceImpl.Fields.URI_ALGORITHM_NAME);

    private static final String OTHER_EMAIL = "other" + EMAIL;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static final String ALREADY_ENABLED = "The time-based one-time password (TOTP) is already enabled for this account.";
    private static final String NOT_STARTED = "The time-based one-time password (TOTP) enrollment has not been started in this session.";
    private static final String CODE_MISMATCH = "The time-based one-time password (TOTP) code does not match the expected code.";

    @Autowired
    private TotpProperties totpProperties;

    private static Map<String, String> confirmRequest(String code) {
        return Map.of(TotpConfirmRequest.Fields.code, code);
    }

    private static String newSecret() {
        byte[] secret = new byte[TotpCodeService.SECRET_BYTES];
        SECURE_RANDOM.nextBytes(secret);
        return Rfc4648Base32.encode(secret);
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private String startEnrollment(ApiClient client, Account account) {
        String secret = newSecret();
        setSessionAttribute(client, PendingTotpEnrollment.SESSION_ATTRIBUTE,
                new PendingTotpEnrollment(totpSecretProtector.protect(account, secret)));
        return secret;
    }

    private PendingTotpEnrollment pendingEnrollmentOf(ApiClient client) {
        return sessionAttributeOf(client, PendingTotpEnrollment.SESSION_ATTRIBUTE);
    }

    @Nested
    public class BeginEnrollment {

        @Test
        public void returnsANewSecretAndKeepsItPendingInTheSession() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);

            JsonNode response = client.json(client.post(BEGIN_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TotpEnrollmentResponse.Fields.secret, notNullValue()))
                    .andExpect(jsonPath("$." + TotpEnrollmentResponse.Fields.digits).value(TotpCodeService.DIGITS))
                    .andExpect(jsonPath("$." + TotpEnrollmentResponse.Fields.periodSeconds)
                            .value(TotpCodeService.TIME_STEP)));

            String secret = response.get(TotpEnrollmentResponse.Fields.secret).asString();
            String issuer = urlEncode(totpProperties.issuer());
            assertEquals(
                    "otpauth://totp/" + issuer + ":" + urlEncode(EMAIL)
                            + "?secret=" + secret
                            + "&issuer=" + issuer
                            + "&algorithm=" + TOTP_URI_ALGORITHM_NAME
                            + "&digits=" + TotpCodeService.DIGITS
                            + "&period=" + TotpCodeService.TIME_STEP,
                    response.get(TotpEnrollmentResponse.Fields.provisioningUri).asString());

            PendingTotpEnrollment pending = pendingEnrollmentOf(client);
            assertNotNull(pending, "The enrollment must be kept in the session.");
            assertEquals(secret, totpSecretProtector.reveal(account, pending.encryptedSecret()));
            assertNull(reload(account).getEncryptedTotpSecret(), "TOTP must be enabled only on confirmation.");
        }

        @Test
        public void replacesAnEarlierEnrollmentOfTheSession() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String earlierSecret = startEnrollment(client, account);

            String secret = client.json(client.post(BEGIN_URL).andExpect(status().isOk()))
                    .get(TotpEnrollmentResponse.Fields.secret).asString();

            assertNotEquals(earlierSecret, secret);
            assertEquals(secret, totpSecretProtector.reveal(account, pendingEnrollmentOf(client).encryptedSecret()));
        }

        @Test
        public void rejectsAnAccountWithTotpAlreadyEnabled() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = login(EMAIL);

            client.post(BEGIN_URL)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_ENABLED));

            assertNull(pendingEnrollmentOf(client));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotEnroll() throws Exception {
            enableEmailTwoFactor(createAccount(EMAIL));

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
        public void enablesTotpAndIssuesTheFirstRecoveryCodes() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String secret = startEnrollment(client, account);

            client.post(CONFIRM_URL, confirmRequest(totpCode(secret)))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorRecoveryCodesResponse.Fields.recoveryCodes,
                            hasSize(RecoveryCodeService.RECOVERY_CODE_COUNT)));

            Account reloaded = reload(account);
            assertEquals(secret, totpSecretProtector.reveal(reloaded, reloaded.getEncryptedTotpSecret()));
            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT, recoveryCodeService.countRemaining(account));
            assertNull(pendingEnrollmentOf(client), "The enrollment must be removed from the session.");
        }

        @Test
        public void keepsTheExistingRecoveryCodes() throws Exception {
            Account account = createAccount(EMAIL);
            enableEmailTwoFactor(account);
            List<String> recoveryCodes = issueRecoveryCodes(account);
            ApiClient client = login(EMAIL);
            String secret = startEnrollment(client, account);

            client.post(CONFIRM_URL, confirmRequest(totpCode(secret)))
                    .andExpect(status().isOk())
                    .andExpect(content().string(""));

            assertNotNull(reload(account).getEncryptedTotpSecret());
            assertEquals(recoveryCodes.size(), recoveryCodeService.countRemaining(account));
        }

        @Test
        public void rejectsAWrongCodeButKeepsTheEnrollment() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String secret = startEnrollment(client, account);

            client.post(CONFIRM_URL, confirmRequest(totpCode(secret, Instant.now().minusSeconds(600))))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(CODE_MISMATCH));

            assertNull(reload(account).getEncryptedTotpSecret());
            assertNotNull(pendingEnrollmentOf(client), "The enrollment must be kept to try again.");
        }

        @Test
        public void rejectsAnEnrollmentThatWasNotProtectedForTheAccount() throws Exception {
            Account account = createAccount(EMAIL);
            Account otherAccount = createAccount(OTHER_EMAIL);
            ApiClient client = login(EMAIL);
            String secret = startEnrollment(client, otherAccount);

            client.post(CONFIRM_URL, confirmRequest(totpCode(secret)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(CODE_MISMATCH));

            assertNull(reload(account).getEncryptedTotpSecret());
        }

        @Test
        public void requiresAStartedEnrollment() throws Exception {
            createAccount(EMAIL);

            login(EMAIL).post(CONFIRM_URL, confirmRequest(newSecret()))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(NOT_STARTED));
        }

        @Test
        public void requiresTheEnrollmentToBeStartedInTheSameSession() throws Exception {
            Account account = createAccount(EMAIL);
            String secret = startEnrollment(login(EMAIL), account);

            login(EMAIL).post(CONFIRM_URL, confirmRequest(totpCode(secret)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(NOT_STARTED));

            assertNull(reload(account).getEncryptedTotpSecret());
        }

        @Test
        public void rejectsAnAccountWithTotpAlreadyEnabledAndDropsTheEnrollment() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            String secret = startEnrollment(client, account);
            String enabledSecret = enableTotp(account);

            client.post(CONFIRM_URL, confirmRequest(totpCode(secret)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_ENABLED));

            Account reloaded = reload(account);
            assertEquals(enabledSecret, totpSecretProtector.reveal(reloaded, reloaded.getEncryptedTotpSecret()));
            assertNull(pendingEnrollmentOf(client));
        }

        @Test
        public void validatesTheRequest() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            startEnrollment(client, account);

            client.post(CONFIRM_URL, confirmRequest("  "))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + TotpConfirmRequest.Fields.code, notNullValue()));

            client.post(CONFIRM_URL, confirmRequest("1".repeat(129)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + TotpConfirmRequest.Fields.code, notNullValue()));

            client.post(CONFIRM_URL, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + TotpConfirmRequest.Fields.code, notNullValue()));

            assertNotNull(pendingEnrollmentOf(client));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotConfirm() throws Exception {
            Account account = createAccount(EMAIL);
            enableEmailTwoFactor(account);
            ApiClient client = loginPending(EMAIL);
            String secret = startEnrollment(client, account);

            client.post(CONFIRM_URL, confirmRequest(totpCode(secret))).andExpect(status().isUnauthorized());

            assertNull(reload(account).getEncryptedTotpSecret());
        }

        @Test
        public void anonymousClientsCannotConfirm() throws Exception {
            client().post(CONFIRM_URL, confirmRequest(newSecret())).andExpect(status().isUnauthorized());
        }
    }
}
