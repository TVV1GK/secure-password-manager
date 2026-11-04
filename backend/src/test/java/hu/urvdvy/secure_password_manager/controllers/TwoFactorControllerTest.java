package hu.urvdvy.secure_password_manager.controllers;

import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;

import hu.urvdvy.secure_password_manager.configurations.properties.TotpProperties;
import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.DisableTwoFactorRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorRecoveryCode;
import hu.urvdvy.secure_password_manager.repositories.TotpUsedTimeStepRepository;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorFailedAttemptRepository;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorRecoveryCodeRepository;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptService;
import hu.urvdvy.secure_password_manager.services.twofactor.email.EmailTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpUsedTimeStepService;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import tools.jackson.databind.JsonNode;

public class TwoFactorControllerTest extends ApiTestBase {

    private static final String TWO_FACTOR_URL = "/api/v1/auth/2fa";

    private static final String LOGIN_REQUIRED = "Login is required.";
    private static final String NOTHING_ENABLED = "No two-factor authentication method is enabled for this account.";
    private static final String AUTHENTICATION_REQUIRED = "Two-factor authentication is required before this resource can be accessed.";
    private static final String CANNOT_BE_DISABLED = "The provided two-factor authentication method cannot be disabled manually.";
    private static final String TOTP_NOT_ENABLED = "The time-based one-time password (TOTP) is not enabled for this account.";

    @Autowired
    private TwoFactorRecoveryCodeRepository twoFactorRecoveryCodeRepository;

    @Autowired
    private TwoFactorFailedAttemptRepository twoFactorFailedAttemptRepository;

    @Autowired
    private TotpUsedTimeStepRepository totpUsedTimeStepRepository;

    @Autowired
    private TwoFactorAttemptService twoFactorAttemptService;

    @Autowired
    private TotpUsedTimeStepService totpUsedTimeStepService;

    @Autowired
    private SecretGeneratorService secretGeneratorService;

    @Autowired
    private TotpProperties totpProperties;

    private static Map<String, String> disableRequest(String method) {
        return Map.of(DisableTwoFactorRequest.Fields.method, method);
    }

    private TwoFactorRecoveryCode storedRecoveryCode(Account account, String code) {
        return twoFactorRecoveryCodeRepository
                .findByAccountAndCodeHash(account, secretGeneratorService.hashKeyed(code))
                .orElse(null);
    }

    private boolean hasFailedAttempts(Account account, String method) {
        return !twoFactorFailedAttemptRepository
                .findAllByAccountAndMethodAndCreatedAtAfterOrderByCreatedAtAsc(account, method, Instant.EPOCH)
                .isEmpty();
    }

    @Nested
    public class Settings {

        @Test
        public void reportsThatNothingIsEnabled() throws Exception {
            createAccount(EMAIL);

            login(EMAIL).get(TWO_FACTOR_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.totp).value(false))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.email).value(false))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.recovery).value(false))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.recoveryCodesRemaining)
                            .value(0))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.mailingEnabled).value(true));
        }

        @Test
        public void reportsTheEnabledMethodsAndTheUnusedRecoveryCodes() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            enableEmailTwoFactor(account);
            List<String> recoveryCodes = issueRecoveryCodes(account);
            recoveryCodeService.redeem(account, recoveryCodes.get(0));

            login(EMAIL).get(TWO_FACTOR_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.totp).value(true))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.email).value(true))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.recovery).value(true))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.recoveryCodesRemaining)
                            .value(RecoveryCodeService.RECOVERY_CODE_COUNT - 1));
        }

        @Test
        public void reportsEmailAsEnabledButMailingAsDisabledWhileMailingIsDisabled() throws Exception {
            Account account = createAccount(EMAIL);
            enableEmailTwoFactor(account);
            ApiClient client = login(EMAIL);
            disableMailing();

            client.get(TWO_FACTOR_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.email).value(true))
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.mailingEnabled).value(false));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCanReadTheirSettings() throws Exception {
            enableTotp(createAccount(EMAIL));

            loginPending(EMAIL).get(TWO_FACTOR_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorSettingsResponse.Fields.totp).value(true));
        }

        @Test
        public void anonymousClientsCannotReadSettings() throws Exception {
            client().get(TWO_FACTOR_URL)
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }

    @Nested
    public class RegenerateRecoveryCodes {

        @Test
        public void replacesTheRecoveryCodes() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            List<String> oldCodes = issueRecoveryCodes(account);
            recoveryCodeService.redeem(account, oldCodes.get(0));

            ApiClient client = login(EMAIL);

            JsonNode response = client.json(client.patch(TWO_FACTOR_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorRecoveryCodesResponse.Fields.recoveryCodes,
                            hasSize(RecoveryCodeService.RECOVERY_CODE_COUNT))));

            for (String oldCode : oldCodes) {
                assertNull(storedRecoveryCode(account, oldCode), "The old recovery codes must be deleted.");
            }
            for (JsonNode newCode : response.get(TwoFactorRecoveryCodesResponse.Fields.recoveryCodes)) {
                TwoFactorRecoveryCode stored = storedRecoveryCode(account, newCode.asString());
                assertNotNull(stored, "The returned recovery codes must be stored.");
                assertNull(stored.getUsedAt());
            }
            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT, recoveryCodeService.countRemaining(account));
        }

        @Test
        public void requiresAnEnabledMethod() throws Exception {
            Account account = createAccount(EMAIL);

            login(EMAIL).patch(TWO_FACTOR_URL)
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(NOTHING_ENABLED));

            assertEquals(0, recoveryCodeService.countRemaining(account));
        }

        @Test
        public void replacesTheRecoveryCodesWhileEnrolledForEmailButMailingIsDisabled() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            enableEmailTwoFactor(account);
            disableMailing();

            client.patch(TWO_FACTOR_URL)
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + TwoFactorRecoveryCodesResponse.Fields.recoveryCodes,
                            hasSize(RecoveryCodeService.RECOVERY_CODE_COUNT)));

            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT, recoveryCodeService.countRemaining(account));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotRegenerate() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            List<String> recoveryCodes = issueRecoveryCodes(account);

            loginPending(EMAIL).patch(TWO_FACTOR_URL)
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(AUTHENTICATION_REQUIRED));

            assertNotNull(storedRecoveryCode(account, recoveryCodes.get(0)));
        }

        @Test
        public void anonymousClientsCannotRegenerate() throws Exception {
            client().patch(TWO_FACTOR_URL)
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }

    @Nested
    public class Disable {

        @Test
        public void disablesTotpAndRemovesItsStateAndTheRecoveryCodesWithTheLastMethod() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            issueRecoveryCodes(account);
            long timeStep = Instant.now().getEpochSecond() / TotpCodeService.TIME_STEP;
            totpUsedTimeStepService.claim(account, timeStep);
            twoFactorAttemptService.registerFailure(
                    account, TotpTwoFactorMethod.METHOD_NAME, totpProperties.attempts().toPolicy());

            login(EMAIL).delete(TWO_FACTOR_URL, disableRequest(TotpTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isNoContent());

            assertNull(reload(account).getEncryptedTotpSecret());
            assertEquals(0, recoveryCodeService.countRemaining(account));
            assertFalse(totpUsedTimeStepRepository.existsByAccountAndTimeStep(account, timeStep));
            assertFalse(hasFailedAttempts(account, TotpTwoFactorMethod.METHOD_NAME));
        }

        @Test
        public void keepsTheRecoveryCodesWhileAnotherMethodIsEnabled() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            enableEmailTwoFactor(account);
            issueRecoveryCodes(account);

            login(EMAIL).delete(TWO_FACTOR_URL, disableRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isNoContent());

            Account reloaded = reload(account);
            assertFalse(reloaded.isEmailTwoFactorEnabled());
            assertNotNull(reloaded.getEncryptedTotpSecret());
            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT, recoveryCodeService.countRemaining(account));
        }

        @Test
        public void rejectsDisablingTheRecoveryCodes() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            issueRecoveryCodes(account);

            login(EMAIL).delete(TWO_FACTOR_URL, disableRequest(RecoveryCodeTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(CANNOT_BE_DISABLED));

            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT, recoveryCodeService.countRemaining(account));
            assertNotNull(reload(account).getEncryptedTotpSecret());
        }

        @Test
        public void rejectsAMethodThatIsNotEnabled() throws Exception {
            enableEmailTwoFactor(createAccount(EMAIL));

            login(EMAIL).delete(TWO_FACTOR_URL, disableRequest(TotpTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(TOTP_NOT_ENABLED));
        }

        @Test
        public void disablesEmailWhileMailingIsDisabled() throws Exception {
            Account account = createAccount(EMAIL);
            enableEmailTwoFactor(account);
            issueRecoveryCodes(account);
            ApiClient client = login(EMAIL);
            disableMailing();

            client.delete(TWO_FACTOR_URL, disableRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isNoContent());

            Account reloaded = reload(account);
            assertFalse(reloaded.isEmailTwoFactorEnabled());
            assertEquals(0, recoveryCodeService.countRemaining(account));
        }

        @Test
        public void validatesTheRequest() throws Exception {
            createAccount(EMAIL);
            ApiClient client = login(EMAIL);

            client.delete(TWO_FACTOR_URL, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + DisableTwoFactorRequest.Fields.method, notNullValue()));

            client.delete(TWO_FACTOR_URL, disableRequest("unknown-method"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + DisableTwoFactorRequest.Fields.method, notNullValue()));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCannotDisable() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);

            loginPending(EMAIL).delete(TWO_FACTOR_URL, disableRequest(TotpTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(AUTHENTICATION_REQUIRED));

            assertNotNull(reload(account).getEncryptedTotpSecret());
        }

        @Test
        public void anonymousClientsCannotDisable() throws Exception {
            client().delete(TWO_FACTOR_URL, disableRequest(TotpTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(LOGIN_REQUIRED));
        }
    }
}
