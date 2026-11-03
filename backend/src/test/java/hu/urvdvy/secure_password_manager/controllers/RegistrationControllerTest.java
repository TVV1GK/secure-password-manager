package hu.urvdvy.secure_password_manager.controllers;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.bouncycastle.openpgp.PGPCompressedData;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.jcajce.JcaPGPObjectFactory;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;
import hu.urvdvy.secure_password_manager.dtos.emailverification.EmailVerificationRequiredResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.exception.ValidationExceptionResponse;
import hu.urvdvy.secure_password_manager.dtos.registration.RegistrationRequest;
import hu.urvdvy.secure_password_manager.entities.EmailVerificationToken;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.pgp.PgpSignerService;
import hu.urvdvy.secure_password_manager.testsupport.ApiClient;
import hu.urvdvy.secure_password_manager.testsupport.ApiTestBase;
import hu.urvdvy.secure_password_manager.testsupport.EmailVerificationTokenIssuer;
import hu.urvdvy.secure_password_manager.testsupport.SrpTestClient;
import tools.jackson.databind.JsonNode;

public class RegistrationControllerTest extends ApiTestBase {

    private static final String MODULUS_URL = "/api/v1/auth/register/modulus";
    private static final String REGISTER_URL = "/api/v1/auth/register";

    private static final String OTHER_EMAIL = "other" + EMAIL;

    private static final String UNEXPECTED_ERROR = "An unexpected error occurred.";
    private static final String NOT_VERIFIED = "The email address has not been verified yet.";
    private static final String DIFFERENT_EMAIL = "The email verification token was issued for a different email address.";
    private static final String DIFFERENT_SESSION = "The email verification token was issued for a different session.";
    private static final String DIFFERENT_PURPOSE = "The email verification token was issued for a different purpose.";
    private static final String ALREADY_REGISTERED = "Email is already registered.";

    @Autowired
    private EmailVerificationTokenIssuer tokenIssuer;

    @MockitoSpyBean
    private PgpSignerService pgpModulusSigner;

    private static Map<String, String> registrationOf(String email) {
        SrpTestClient.Credentials credentials = SrpTestClient.generateCredentials(email, PASSWORD);
        return Map.of(
                RegistrationRequest.Fields.email, email,
                RegistrationRequest.Fields.salt, credentials.salt(),
                RegistrationRequest.Fields.verifier, credentials.verifier());
    }

    private static String literalDataOf(String armored) throws Exception {
        try (InputStream in = PGPUtil.getDecoderStream(
                new ByteArrayInputStream(armored.getBytes(StandardCharsets.UTF_8)))) {
            JcaPGPObjectFactory factory = new JcaPGPObjectFactory(in);
            Object object = factory.nextObject();
            while (object != null) {
                if (object instanceof PGPCompressedData compressed) {
                    factory = new JcaPGPObjectFactory(compressed.getDataStream());
                } else if (object instanceof PGPLiteralData literal) {
                    return new String(literal.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                }
                object = factory.nextObject();
            }
        }
        throw new AssertionError("The signed message does not contain literal data.");
    }

    private String issueToken(ApiClient client, String email, EmailVerificationPurpose purpose, boolean verified) {
        return tokenIssuer.issueToken(sessionIdOf(client), email, purpose, verified);
    }

    private String issueToken(ApiClient client, String email) {
        return issueToken(client, email, EmailVerificationPurpose.REGISTRATION, true);
    }

    @Nested
    public class Modulus {

        @Test
        public void clientsReceiveTheSignedGroupParameters() throws Exception {
            String armored = client().get(MODULUS_URL)
                    .andExpect(status().isOk())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.TEXT_PLAIN))
                    .andExpect(content().string(containsString("-----BEGIN PGP MESSAGE-----")))
                    .andReturn().getResponse().getContentAsString();

            JsonNode modulus = objectMapper.readTree(literalDataOf(armored));
            SRP6GroupParameters group = new SrpConfig().srp6GroupParameters();
            assertEquals(HexUtil.toHex(group.getN()), modulus.get("modulus").asString());
            assertEquals(HexUtil.toHex(group.getG()), modulus.get("generator").asString());
            assertEquals(SrpConfig.HASH_ALGORITHM, modulus.get("hashAlgorithm").asString());
            assertEquals(group.getN().bitLength(), modulus.get("bits").asInt());
            assertEquals(SrpConfig.GROUP_HEX_LENGTH, modulus.get("groupHexLength").asInt());
            assertEquals(SrpConfig.SALT_HEX_LENGTH, modulus.get("saltHexLength").asInt());
            assertEquals(SrpConfig.EVIDENCE_HEX_LENGTH, modulus.get("evidenceHexLength").asInt());
        }

        @Test
        public void failsToSignGroupParameters() throws Exception {
            doThrow(new PGPException("Failed to sign group parameters.")).when(pgpModulusSigner)
                    .signAndArmor(any(String.class), any(String.class));

            client().get(MODULUS_URL)
                    .andExpect(status().isInternalServerError())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(UNEXPECTED_ERROR));
        }
    }

    @Nested
    public class Register {

        @Test
        public void createsTheAccountWhenMailingIsDisabled() throws Exception {
            disableMailing();

            client().post(REGISTER_URL, registrationOf(EMAIL)).andExpect(status().isCreated());

            assertTrue(accountRepository.existsByEmail(EMAIL));
            assertNoMailSent();
        }

        @Test
        public void normalizesTheEmailAddress() throws Exception {
            disableMailing();
            String unnormalizedEmail = "  Test@EXaMple.CoM ";

            client().post(REGISTER_URL, registrationOf(unnormalizedEmail)).andExpect(status().isCreated());

            assertTrue(accountRepository.existsByEmail("test@example.com"));
        }

        @Test
        public void requiresEmailVerificationWhenMailingIsEnabled() throws Exception {
            ApiClient client = client();
            String token = client.json(client.post(REGISTER_URL, registrationOf(EMAIL))
                    .andExpect(status().isUnprocessableContent())
                    .andExpect(jsonPath("$." + EmailVerificationRequiredResponse.Fields.status)
                            .value(HttpStatus.UNPROCESSABLE_CONTENT.value()))
                    .andExpect(jsonPath("$." + EmailVerificationRequiredResponse.Fields.verificationToken,
                            notNullValue())))
                    .get(EmailVerificationRequiredResponse.Fields.verificationToken).asString();

            List<EmailVerificationToken> tokens = tokenIssuer.tokensOfSession(sessionIdOf(client));
            assertEquals(1, tokens.size(), "Exactly one token must be issued for the session.");
            EmailVerificationToken savedToken = tokens.get(0);
            assertEquals(tokenIssuer.hashOf(token), savedToken.getTokenHash());
            assertEquals(EMAIL, savedToken.getEmail());
            assertEquals(EmailVerificationPurpose.REGISTRATION, savedToken.getPurpose());
            assertFalse(savedToken.isVerified());

            assertFalse(accountRepository.existsByEmail(EMAIL));
            assertEquals(1, sentMailCount());
            lastSentCode(EMAIL);
        }

        @Test
        public void createsTheAccountWithAVerifiedEmailAddress() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);

            client.postWithToken(REGISTER_URL, token, registrationOf(EMAIL)).andExpect(status().isCreated());

            assertTrue(accountRepository.existsByEmail(EMAIL));
        }

        @Test
        public void aVerificationTokenCanBeUsedOnlyOnce() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);
            client.postWithToken(REGISTER_URL, token, registrationOf(EMAIL)).andExpect(status().isCreated());

            client.postWithToken(REGISTER_URL, token, registrationOf(EMAIL)).andExpect(status().isForbidden());
        }

        @Test
        public void rejectsATokenWhoseEmailAddressIsNotVerifiedYet() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL, EmailVerificationPurpose.REGISTRATION, false);

            client.postWithToken(REGISTER_URL, token, registrationOf(EMAIL))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(NOT_VERIFIED));

            assertFalse(accountRepository.existsByEmail(EMAIL));
        }

        @Test
        public void rejectsATokenIssuedForADifferentEmailAddress() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL);

            client.postWithToken(REGISTER_URL, token, registrationOf(OTHER_EMAIL))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(DIFFERENT_EMAIL));
        }

        @Test
        public void rejectsATokenIssuedForADifferentSession() throws Exception {
            String token = issueToken(clientWithSession(), EMAIL);

            clientWithSession().postWithToken(REGISTER_URL, token, registrationOf(EMAIL))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(DIFFERENT_SESSION));
        }

        @Test
        public void rejectsATokenIssuedForADifferentPurpose() throws Exception {
            ApiClient client = clientWithSession();
            String token = issueToken(client, EMAIL, EmailVerificationPurpose.TWO_FACTOR, true);

            client.postWithToken(REGISTER_URL, token, registrationOf(EMAIL))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(DIFFERENT_PURPOSE));

            assertFalse(accountRepository.existsByEmail(EMAIL));
        }

        @Test
        public void rejectsAnUnknownToken() throws Exception {
            client().postWithToken(REGISTER_URL, "unknown-token", registrationOf(EMAIL))
                    .andExpect(status().isForbidden());
        }

        @Test
        public void rejectsAnAlreadyRegisteredEmailAddress() throws Exception {
            disableMailing();
            createAccount(EMAIL);

            client().post(REGISTER_URL, registrationOf(EMAIL))
                    .andExpect(status().isConflict())
                    .andExpect(jsonPath("$." + ApiExceptionResponse.Fields.error).value(ALREADY_REGISTERED));
        }

        @Test
        public void validatesTheRequest() throws Exception {
            client().post(REGISTER_URL, Map.of(
                    RegistrationRequest.Fields.email, "not-an-email",
                    RegistrationRequest.Fields.salt, "abc",
                    RegistrationRequest.Fields.verifier, "xyz"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + RegistrationRequest.Fields.email, notNullValue()))
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + RegistrationRequest.Fields.salt, notNullValue()))
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + RegistrationRequest.Fields.verifier, notNullValue()));

            assertNoMailSent();
        }

        @Test
        public void requiresEveryField() throws Exception {
            client().post(REGISTER_URL, Map.of())
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath(
                            "$." + ValidationExceptionResponse.Fields.errors + "." + RegistrationRequest.Fields.email,
                            notNullValue()))
                    .andExpect(jsonPath(
                            "$." + ValidationExceptionResponse.Fields.errors + "." + RegistrationRequest.Fields.salt,
                            notNullValue()))
                    .andExpect(jsonPath("$." + ValidationExceptionResponse.Fields.errors + "."
                            + RegistrationRequest.Fields.verifier, notNullValue()));
        }

        @Test
        public void clientsWaitingOnTwoFactorAuthenticationCanRegister() throws Exception {
            enableTotp(createAccount(EMAIL));
            ApiClient client = loginPending(EMAIL);
            disableMailing();

            client.post(REGISTER_URL, registrationOf("other" + EMAIL)).andExpect(status().isCreated());
        }

        @Test
        public void loggedInClientsCannotRegister() throws Exception {
            createAccount(EMAIL);
            ApiClient client = login(EMAIL);

            client.post(REGISTER_URL, registrationOf(OTHER_EMAIL)).andExpect(status().isForbidden());

            assertFalse(accountRepository.existsByEmail(OTHER_EMAIL));
        }
    }
}
