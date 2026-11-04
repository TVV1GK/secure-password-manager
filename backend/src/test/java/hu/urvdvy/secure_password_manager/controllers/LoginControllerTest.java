package hu.urvdvy.secure_password_manager.controllers;

import static org.hamcrest.Matchers.hasLength;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.startsWith;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import hu.urvdvy.secure_password_manager.configurations.properties.RecoveryCodeProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.TotpProperties;
import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.configurations.security.PendingTwoFactorAuthenticationToken;
import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;
import hu.urvdvy.secure_password_manager.dtos.attempt.AttemptResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.EmailTwoFactorTokenResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorChallengeRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.login.SrpServerExchange;
import hu.urvdvy.secure_password_manager.services.login.attempt.LoginAttemptService;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptService;
import hu.urvdvy.secure_password_manager.services.twofactor.email.EmailTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpUsedTimeStepService;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import hu.urvdvy.secure_password_manager.testsupport.EmailVerificationTokenIssuer;
import hu.urvdvy.secure_password_manager.testsupport.SrpTestClient;
import tools.jackson.databind.JsonNode;

public class LoginControllerTest extends ApiTestBase {

    private static final String INIT_URL = "/api/v1/auth/login/init";
    private static final String COMPLETE_URL = "/api/v1/auth/login/complete";
    private static final String SECOND_FACTOR_URL = "/api/v1/auth/login/2fa";
    private static final String CHALLENGE_URL = "/api/v1/auth/login/2fa/challenge";

    private static final String UNKNOWN_EMAIL = "unknown" + EMAIL;
    private static final String WRONG_PASSWORD = "wrong" + PASSWORD;

    private static final String INVALID_CREDENTIALS = "Invalid credentials.";
    private static final String NOT_INITIATED = "Login has not been initiated.";
    private static final String SESSION_TIMED_OUT = "Login session has timed out.";
    private static final String LOGIN_COOLDOWN = "Too many failed login attempts.";
    private static final String ACCOUNT_NOT_FOUND = "Account not found.";
    private static final String TWO_FACTOR_COOLDOWN = "Too many failed two-factor authentication attempts.";
    private static final String TOTP_CODE_MISMATCH = "The time-based one-time password (TOTP) code does not match the expected code.";
    private static final String TOTP_CODE_ALREADY_USED = "This time-based one-time password (TOTP) code has already been used."
            + " Wait for your authenticator application to show the next one.";
    private static final String RECOVERY_CODE_ALREADY_USED = "The recovery code has already been used.";
    private static final String RECOVERY_CODE_NO_MATCH = "The provided code does not match any of the recovery codes associated with the account.";
    private static final String EMAIL_TOKEN_MISMATCH = "The email two-factor authentication token is missing or invalid.";
    private static final String EMAIL_NOT_ENABLED = "The email two-factor authentication is not enabled for this account.";
    private static final String CHALLENGE_NOT_SUPPORTED = "The provided two-factor authentication method does not support challenges.";

    @Autowired
    private SRP6GroupParameters srp6GroupParameters;

    @Autowired
    private LoginAttemptService loginAttemptService;

    @Autowired
    private TwoFactorAttemptService twoFactorAttemptService;

    @Autowired
    private TotpUsedTimeStepService totpUsedTimeStepService;

    @Autowired
    private TotpProperties totpProperties;

    @Autowired
    private RecoveryCodeProperties recoveryCodeProperties;

    @Autowired
    private EmailVerificationTokenIssuer tokenIssuer;

    private int loginMaxAttempts() {
        return loginProperties.attempts().maxAttempts();
    }

    private static Map<String, String> initRequest(String email) {
        return Map.of(LoginInitRequest.Fields.email, email);
    }

    private static Map<String, String> completeRequest(SrpTestClient.Proof proof) {
        return Map.of(
                LoginCompleteRequest.Fields.clientPublicValue, proof.clientPublicValue(),
                LoginCompleteRequest.Fields.clientEvidenceMessage, proof.clientEvidenceMessage());
    }

    private static Map<String, String> wrongProofRequest() {
        return Map.of(
                LoginCompleteRequest.Fields.clientPublicValue, "abc",
                LoginCompleteRequest.Fields.clientEvidenceMessage, "a".repeat(SrpConfig.EVIDENCE_HEX_LENGTH));
    }

    private static Map<String, String> secondFactorRequest(String method, String code) {
        return Map.of(
                TwoFactorRequest.Fields.method, method,
                TwoFactorRequest.Fields.code, code);
    }

    private static Map<String, String> secondFactorRequest(String method) {
        return Map.of(TwoFactorRequest.Fields.method, method);
    }

    private static Map<String, String> challengeRequest(String method) {
        return Map.of(TwoFactorChallengeRequest.Fields.method, method);
    }

    private SrpTestClient.Proof startLogin(ApiClient client, String email, String salt, String verifier,
            boolean knownIdentity, String password, Instant expiresAt) throws Exception {
        SrpServerExchange exchange = new SrpServerExchange(
                email, srp6GroupParameters, HexUtil.toBigInteger(verifier), knownIdentity, expiresAt);
        setSessionAttribute(client, SrpServerExchange.SESSION_ATTRIBUTE, exchange);

        return SrpTestClient.respond(email, salt, password, HexUtil.toHex(exchange.getServerPublicValue()));
    }

    private SrpTestClient.Proof startLogin(ApiClient client, Account account, String password, Instant expiresAt)
            throws Exception {
        return startLogin(client, account.getEmail(), account.getSrpSalt(), account.getSrpVerifier(), true,
                password, expiresAt);
    }

    private SrpTestClient.Proof startLogin(ApiClient client, Account account, String password) throws Exception {
        return startLogin(client, account, password, Instant.now().plus(loginProperties.timeout()));
    }

    private Authentication authenticationOf(ApiClient client) {
        SecurityContext context = sessionAttributeOf(client,
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        return context == null ? null : context.getAuthentication();
    }

    private void assertLoggedIn(ApiClient client, Account account) {
        Authentication authentication = authenticationOf(client);
        assertInstanceOf(PreAuthenticatedAuthenticationToken.class, authentication, "The client must be logged in.");
        assertEquals(new AccountPrincipal(account.getId(), account.getEmail()), authentication.getPrincipal());
    }

    private void assertWaitingOnTwoFactorAuthentication(ApiClient client) {
        assertInstanceOf(PendingTwoFactorAuthenticationToken.class, authenticationOf(client),
                "The client must still wait on two-factor authentication.");
    }

    private SrpServerExchange exchangeOf(ApiClient client) {
        return sessionAttributeOf(client, SrpServerExchange.SESSION_ATTRIBUTE);
    }

    @Nested
    public class InitiateLogin {

        @Test
        public void returnsTheSaltOfTheAccountAndKeepsTheExchangeInTheSession() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = client();

            JsonNode response = client.json(client.post(INIT_URL, initRequest(EMAIL))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + LoginInitResponse.Fields.salt).value(account.getSrpSalt()))
                    .andExpect(jsonPath("$." + LoginInitResponse.Fields.serverPublicValue, notNullValue())));

            SrpServerExchange exchange = exchangeOf(client);
            assertNotNull(exchange, "The exchange must be kept in the session.");
            assertEquals(EMAIL, exchange.getIdentity());
            assertTrue(exchange.isKnownIdentity());
            assertEquals(HexUtil.toBigInteger(account.getSrpVerifier()), exchange.getVerifier());
            assertEquals(response.get(LoginInitResponse.Fields.serverPublicValue).asString(),
                    HexUtil.toHex(exchange.getServerPublicValue()));
        }

        @Test
        public void normalizesTheEmailAddress() throws Exception {
            String normalizedEmail = "test@example.com";
            String unnormalizedEmail = "  Test@EXaMple.CoM ";
            Account account = createAccount(normalizedEmail);
            ApiClient client = client();

            client.post(INIT_URL, initRequest(unnormalizedEmail))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + LoginInitResponse.Fields.salt).value(account.getSrpSalt()));

            assertEquals(normalizedEmail, exchangeOf(client).getIdentity());
        }

        @Test
        public void returnsAStableFakeSaltForAnUnknownEmailAddress() throws Exception {
            ApiClient client = client();
            String firstSalt = client.json(client.post(INIT_URL, initRequest(UNKNOWN_EMAIL))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + LoginInitResponse.Fields.salt, hasLength(SrpConfig.SALT_HEX_LENGTH)))
                    .andExpect(jsonPath("$." + LoginInitResponse.Fields.serverPublicValue, notNullValue())))
                    .get(LoginInitResponse.Fields.salt).asString();

            ApiClient otherClient = client();
            String secondSalt = otherClient.json(otherClient.post(INIT_URL, initRequest(UNKNOWN_EMAIL)))
                    .get(LoginInitResponse.Fields.salt).asString();

            assertEquals(firstSalt, secondSalt, "An unknown address must not be revealed by a changing salt.");
            assertFalse(exchangeOf(client).isKnownIdentity());
            assertFalse(exchangeOf(otherClient).isKnownIdentity());
        }

        @Test
        public void validatesTheRequest() throws Exception {
            client().post(INIT_URL, initRequest("not-an-email"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + LoginInitRequest.Fields.email, notNullValue()));

            client().post(INIT_URL, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + LoginInitRequest.Fields.email, notNullValue()));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCanRestartTheLogin() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(INIT_URL, initRequest(EMAIL)).andExpect(status().isOk());

            assertNotNull(exchangeOf(client));
        }

        @Test
        public void loggedInClientsCannotInitiateALogin() throws Exception {
            createAccount(EMAIL);
            ApiClient client = login(EMAIL);

            client.post(INIT_URL, initRequest(EMAIL)).andExpect(status().isForbidden());

            assertNull(exchangeOf(client));
        }
    }

    @Nested
    public class CompleteLogin {

        @Test
        public void logsInWithTheCorrectPassword() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = clientWithSession();
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);

            JsonNode response = client.json(client.post(COMPLETE_URL, completeRequest(proof))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactorRequired).value(false))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactor + "."
                            + TwoFactorSettingsResponse.Fields.totp).value(false))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactor + "."
                            + TwoFactorSettingsResponse.Fields.email).value(false))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactor + "."
                            + TwoFactorSettingsResponse.Fields.recovery).value(false)));

            assertTrue(proof.verifyServer(response.get(LoginCompleteResponse.Fields.serverEvidenceMessage).asString()),
                    "The server must prove that it knows the verifier.");
            assertLoggedIn(client, account);
            assertNull(exchangeOf(client), "The exchange must be removed from the session.");
        }

        @Test
        public void rotatesTheSessionIdAndDropsTheEmailVerificationTokensOfTheSession() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = clientWithSession();
            String oldSessionId = sessionIdOf(client);
            tokenIssuer.issueToken(oldSessionId, EMAIL, EmailVerificationPurpose.REGISTRATION, true);
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);

            client.post(COMPLETE_URL, completeRequest(proof)).andExpect(status().isOk());

            assertNotEquals(oldSessionId, sessionIdOf(client), "The session ID must change on login.");
            assertTrue(tokenIssuer.tokensOfSession(oldSessionId).isEmpty());
            assertTrue(tokenIssuer.tokensOfSession(sessionIdOf(client)).isEmpty());
        }

        @Test
        public void waitsOnTwoFactorAuthenticationWhenItIsEnabled() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            issueRecoveryCodes(account);
            ApiClient client = clientWithSession();
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);

            client.post(COMPLETE_URL, completeRequest(proof))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.serverEvidenceMessage, notNullValue()))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactorRequired).value(true))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactor + "."
                            + TwoFactorSettingsResponse.Fields.totp).value(true))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactor + "."
                            + TwoFactorSettingsResponse.Fields.email).value(false))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactor + "."
                            + TwoFactorSettingsResponse.Fields.recovery).value(true))
                    .andExpect(jsonPath("$." + LoginCompleteResponse.Fields.twoFactor + "."
                            + TwoFactorSettingsResponse.Fields.recoveryCodesRemaining)
                            .value(RecoveryCodeService.RECOVERY_CODE_COUNT));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void movesTheEmailVerificationTokensToTheNewSessionWhenWaitingOnTwoFactorAuthentication()
                throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            ApiClient client = clientWithSession();
            String oldSessionId = sessionIdOf(client);
            String token = tokenIssuer.issueToken(oldSessionId, EMAIL, EmailVerificationPurpose.TWO_FACTOR, false);
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);

            client.post(COMPLETE_URL, completeRequest(proof)).andExpect(status().isOk());

            assertTrue(tokenIssuer.tokensOfSession(oldSessionId).isEmpty());
            List<EmailVerificationToken> tokens = tokenIssuer.tokensOfSession(sessionIdOf(client));
            assertEquals(1, tokens.size(), "The token must follow the client to its new session.");
            assertEquals(tokenIssuer.hashOf(token), tokens.get(0).getTokenHash());
        }

        @Test
        public void rejectsTheWrongPassword() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = clientWithSession();
            SrpTestClient.Proof proof = startLogin(client, account, WRONG_PASSWORD);

            client.post(COMPLETE_URL, completeRequest(proof))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(INVALID_CREDENTIALS))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft).value(loginMaxAttempts() - 1));

            assertNull(authenticationOf(client));
            assertNotNull(exchangeOf(client), "The exchange must be kept to try again.");
        }

        @Test
        public void rejectsAnUnknownEmailAddressEvenWithAMatchingProof() throws Exception {
            ApiClient client = clientWithSession();
            SrpTestClient.Credentials credentials = SrpTestClient.generateCredentials(UNKNOWN_EMAIL, PASSWORD);
            SrpTestClient.Proof proof = startLogin(client, UNKNOWN_EMAIL, credentials.salt(), credentials.verifier(),
                    false, PASSWORD, Instant.now().plus(loginProperties.timeout()));

            client.post(COMPLETE_URL, completeRequest(proof))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(INVALID_CREDENTIALS))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft).value(loginMaxAttempts() - 1));

            assertNull(authenticationOf(client));
        }

        @Test
        public void rejectsAHexadecimalValueThatIsNotAProof() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = clientWithSession();
            startLogin(client, account, PASSWORD);

            client.post(COMPLETE_URL, wrongProofRequest())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(INVALID_CREDENTIALS))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft).value(loginMaxAttempts() - 1));
        }

        @Test
        public void locksTheEmailAddressAfterTooManyFailedAttempts() throws Exception {
            Account account = createAccount(EMAIL);
            for (int i = 0; i < loginMaxAttempts(); i++) {
                loginAttemptService.registerFailure(EMAIL);
            }
            ApiClient client = clientWithSession();
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);

            client.post(COMPLETE_URL, completeRequest(proof))
                    .andExpect(status().isTooManyRequests())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error, startsWith(LOGIN_COOLDOWN)))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft).value(0))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.retryAfterMilliseconds, notNullValue()));

            assertNull(authenticationOf(client));
        }

        @Test
        public void aSuccessfulLoginResetsTheFailedAttempts() throws Exception {
            Account account = createAccount(EMAIL);
            loginAttemptService.registerFailure(EMAIL);
            ApiClient client = clientWithSession();
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);

            client.post(COMPLETE_URL, completeRequest(proof)).andExpect(status().isOk());

            assertEquals(loginMaxAttempts(), loginAttemptService.getStateOf(EMAIL).triesLeft());
        }

        @Test
        public void rejectsATimedOutExchange() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = clientWithSession();
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD,
                    Instant.now().minus(Duration.ofSeconds(1)));

            client.post(COMPLETE_URL, completeRequest(proof))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(SESSION_TIMED_OUT));

            assertNull(exchangeOf(client), "A timed out exchange must be removed from the session.");
            assertEquals(loginMaxAttempts(), loginAttemptService.getStateOf(EMAIL).triesLeft(),
                    "A timeout must not count as a failed attempt.");
        }

        @Test
        public void requiresAnInitiatedLogin() throws Exception {
            clientWithSession().post(COMPLETE_URL, wrongProofRequest())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(NOT_INITIATED));
        }

        @Test
        public void failsWhenTheAccountWasDeletedMeanwhile() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = clientWithSession();
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);
            accountRepository.delete(account);

            client.post(COMPLETE_URL, completeRequest(proof))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ACCOUNT_NOT_FOUND));

            assertNull(authenticationOf(client));
        }

        @Test
        public void validatesTheRequest() throws Exception {
            client().post(COMPLETE_URL, Map.of(
                    LoginCompleteRequest.Fields.clientPublicValue, "not hex",
                    LoginCompleteRequest.Fields.clientEvidenceMessage, "abc"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + LoginCompleteRequest.Fields.clientPublicValue, notNullValue()))
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + LoginCompleteRequest.Fields.clientEvidenceMessage, notNullValue()));

            client().post(COMPLETE_URL, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + LoginCompleteRequest.Fields.clientPublicValue, notNullValue()))
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + LoginCompleteRequest.Fields.clientEvidenceMessage, notNullValue()));
        }

        @Test
        public void loggedInClientsCannotCompleteALogin() throws Exception {
            Account account = createAccount(EMAIL);
            ApiClient client = login(EMAIL);
            SrpTestClient.Proof proof = startLogin(client, account, PASSWORD);

            client.post(COMPLETE_URL, completeRequest(proof)).andExpect(status().isForbidden());
        }
    }

    @Nested
    public class VerifyPendingLogin {

        @Test
        public void completesTheLoginWithATotpCode() throws Exception {
            Account account = createAccount(EMAIL);
            String secret = enableTotp(account);
            ApiClient client = loginPending(EMAIL);
            String oldSessionId = sessionIdOf(client);
            tokenIssuer.issueToken(oldSessionId, EMAIL, EmailVerificationPurpose.TWO_FACTOR, false);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(TotpTwoFactorMethod.METHOD_NAME, totpCode(secret)))
                    .andExpect(status().isOk());

            assertLoggedIn(client, account);
            assertNotEquals(oldSessionId, sessionIdOf(client), "The session ID must change on login.");
            assertTrue(tokenIssuer.tokensOfSession(oldSessionId).isEmpty());
        }

        @Test
        public void rejectsAWrongTotpCode() throws Exception {
            String secret = enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(
                    TotpTwoFactorMethod.METHOD_NAME,
                    totpCode(secret,
                            Instant.now().minusSeconds(TotpCodeService.TIME_STEP * (TotpCodeService.WINDOW + 1)))))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(TOTP_CODE_MISMATCH))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft)
                            .value(totpProperties.attempts().maxAttempts() - 1));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void rejectsATotpCodeWhoseTimeStepIsAlreadyUsed() throws Exception {
            Account account = createAccount(EMAIL);
            String secret = enableTotp(account);
            Instant now = Instant.now();
            totpUsedTimeStepService.claim(account, now.getEpochSecond() / TotpCodeService.TIME_STEP);
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(TotpTwoFactorMethod.METHOD_NAME, totpCode(secret, now)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(TOTP_CODE_ALREADY_USED))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft)
                            .value(totpProperties.attempts().maxAttempts()));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void locksTheMethodAfterTooManyWrongCodes() throws Exception {
            Account account = createAccount(EMAIL);
            String secret = enableTotp(account);
            for (int i = 0; i < totpProperties.attempts().maxAttempts(); i++) {
                twoFactorAttemptService.registerFailure(
                        account, TotpTwoFactorMethod.METHOD_NAME, totpProperties.attempts().toPolicy());
            }
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(TotpTwoFactorMethod.METHOD_NAME, totpCode(secret)))
                    .andExpect(status().isTooManyRequests())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error, startsWith(TWO_FACTOR_COOLDOWN)))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft).value(0))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.retryAfterMilliseconds, notNullValue()));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void completesTheLoginWithARecoveryCode() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            List<String> recoveryCodes = issueRecoveryCodes(account);
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL,
                    secondFactorRequest(RecoveryCodeTwoFactorMethod.METHOD_NAME, recoveryCodes.get(0)))
                    .andExpect(status().isOk());

            assertLoggedIn(client, account);
            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT - 1, recoveryCodeService.countRemaining(account));
        }

        @Test
        public void rejectsAUsedRecoveryCode() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            List<String> recoveryCodes = issueRecoveryCodes(account);
            recoveryCodeService.redeem(account, recoveryCodes.get(0));
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL,
                    secondFactorRequest(RecoveryCodeTwoFactorMethod.METHOD_NAME, recoveryCodes.get(0)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(RECOVERY_CODE_ALREADY_USED));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void rejectsAnUnknownRecoveryCode() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            issueRecoveryCodes(account);
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(RecoveryCodeTwoFactorMethod.METHOD_NAME, "unknown-code"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(RECOVERY_CODE_NO_MATCH))
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.triesLeft)
                            .value(recoveryCodeProperties.attempts().maxAttempts() - 1));

            assertEquals(RecoveryCodeService.RECOVERY_CODE_COUNT, recoveryCodeService.countRemaining(account));
        }

        @Test
        public void completesTheLoginWithAVerifiedEmailToken() throws Exception {
            Account account = createAccount(EMAIL);
            enableEmailTwoFactor(account);
            ApiClient client = loginPending(EMAIL);
            String token = tokenIssuer.issueToken(sessionIdOf(client), EMAIL, EmailVerificationPurpose.TWO_FACTOR,
                    true);

            client.postWithToken(SECOND_FACTOR_URL, token, secondFactorRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isOk());

            assertLoggedIn(client, account);
            assertTrue(tokenIssuer.tokensOfSession(sessionIdOf(client)).isEmpty());
        }

        @Test
        public void rejectsAnUnverifiedEmailToken() throws Exception {
            enableEmailTwoFactor(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);
            String token = tokenIssuer.issueToken(sessionIdOf(client), EMAIL, EmailVerificationPurpose.TWO_FACTOR,
                    false);

            client.postWithToken(SECOND_FACTOR_URL, token, secondFactorRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(EMAIL_TOKEN_MISMATCH));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void rejectsAMissingEmailToken() throws Exception {
            enableEmailTwoFactor(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + AttemptResponse.Fields.error).value(EMAIL_TOKEN_MISMATCH));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void rejectsAMethodThatIsNotEnabled() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EMAIL_NOT_ENABLED));

            assertWaitingOnTwoFactorAuthentication(client);
        }

        @Test
        public void validatesTheRequest() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(SECOND_FACTOR_URL, Map.of(TwoFactorRequest.Fields.code, totpCode(TOTP_SECRET)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + TwoFactorRequest.Fields.method, notNullValue()));

            client.post(SECOND_FACTOR_URL, secondFactorRequest("unknown-method", totpCode(TOTP_SECRET)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + TwoFactorRequest.Fields.method, notNullValue()));

            client.post(SECOND_FACTOR_URL, secondFactorRequest(TotpTwoFactorMethod.METHOD_NAME, "1".repeat(129)))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + TwoFactorRequest.Fields.code, notNullValue()));
        }

        @Test
        public void failsWhenTheAccountWasDeletedMeanwhile() throws Exception {
            Account account = createAccount(EMAIL);
            String secret = enableTotp(account);
            ApiClient client = loginPending(EMAIL);
            accountRepository.delete(account);

            client.post(SECOND_FACTOR_URL, secondFactorRequest(TotpTwoFactorMethod.METHOD_NAME, totpCode(secret)))
                    .andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ACCOUNT_NOT_FOUND));

            assertNull(authenticationOf(client), "The pending login must be cleared.");
        }

        @Test
        public void anonymousClientsCannotSubmitASecondFactor() throws Exception {
            client().post(SECOND_FACTOR_URL,
                    secondFactorRequest(TotpTwoFactorMethod.METHOD_NAME, totpCode(TOTP_SECRET)))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        public void loggedInClientsCannotSubmitASecondFactor() throws Exception {
            createAccount(EMAIL);

            login(EMAIL)
                    .post(SECOND_FACTOR_URL,
                            secondFactorRequest(TotpTwoFactorMethod.METHOD_NAME, totpCode(TOTP_SECRET)))
                    .andExpect(status().isForbidden());
        }
    }

    @Nested
    public class SendSecondFactorChallenge {

        @Test
        public void issuesAnEmailVerificationTokenWithoutSendingACode() throws Exception {
            enableEmailTwoFactor(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            String token = client.json(client.post(CHALLENGE_URL, challengeRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$." + EmailTwoFactorTokenResponse.Fields.token, notNullValue())))
                    .get(EmailTwoFactorTokenResponse.Fields.token).asString();

            List<EmailVerificationToken> tokens = tokenIssuer.tokensOfSession(sessionIdOf(client));
            assertEquals(1, tokens.size(), "Exactly one token must be issued for the session.");
            EmailVerificationToken savedToken = tokens.get(0);
            assertEquals(tokenIssuer.hashOf(token), savedToken.getTokenHash());
            assertEquals(EMAIL, savedToken.getEmail());
            assertEquals(EmailVerificationPurpose.TWO_FACTOR, savedToken.getPurpose());
            assertFalse(savedToken.isVerified());
            assertNoMailSent();
        }

        @Test
        public void rejectsAMethodWithoutChallenges() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(CHALLENGE_URL, challengeRequest(TotpTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(CHALLENGE_NOT_SUPPORTED));
        }

        @Test
        public void rejectsAMethodThatIsNotEnabled() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(CHALLENGE_URL, challengeRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EMAIL_NOT_ENABLED));

            assertTrue(tokenIssuer.tokensOfSession(sessionIdOf(client)).isEmpty());
        }

        @Test
        public void treatsEmailAsNotEnabledWhileMailingIsDisabled() throws Exception {
            Account account = createAccount(EMAIL);
            enableTotp(account);
            enableEmailTwoFactor(account);
            ApiClient client = loginPending(EMAIL);
            disableMailing();

            client.post(CHALLENGE_URL, challengeRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(EMAIL_NOT_ENABLED));

            assertTrue(tokenIssuer.tokensOfSession(sessionIdOf(client)).isEmpty());
        }

        @Test
        public void validatesTheRequest() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);

            client.post(CHALLENGE_URL, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + TwoFactorChallengeRequest.Fields.method, notNullValue()));
        }

        @Test
        public void anonymousClientsCannotRequestAChallenge() throws Exception {
            client().post(CHALLENGE_URL, challengeRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isUnauthorized());
        }

        @Test
        public void loggedInClientsCannotRequestAChallenge() throws Exception {
            createAccount(EMAIL);

            login(EMAIL).post(CHALLENGE_URL, challengeRequest(EmailTwoFactorMethod.METHOD_NAME))
                    .andExpect(status().isForbidden());
        }
    }
}
