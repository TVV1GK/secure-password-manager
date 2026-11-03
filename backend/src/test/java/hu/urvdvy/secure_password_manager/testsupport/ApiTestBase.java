package hu.urvdvy.secure_password_manager.testsupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.mockito.ArgumentCaptor;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.mail.MailerService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.Rfc4648Base32;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpSecretProtectorService;
import jakarta.mail.BodyPart;
import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles(ProfileValidator.PROFILE_TEST)
@TestPropertySource("classpath:application-test.properties")
public abstract class ApiTestBase {

    private static final String SECRET_KEY_PASSPHRASE = "a-very-strong-PASSPHRASE-for-testing";

    protected static final String EMAIL = "test@example.com";
    protected static final String PASSWORD = "a-very-strong-PASSWORD-for-testing";

    private static final Pattern EMAIL_VERIFICATION_CODE_IN_EMAIL_PATTERN = Pattern
            .compile("(?m)^\\s*(\\d{" + EmailVerificationService.CODE_LENGTH + "})\\s*$");

    private static Path secretKeyFile;

    @Autowired
    protected MockMvc mockMvc;

    @Autowired
    protected ObjectMapper objectMapper;

    @Autowired
    protected JdbcTemplate jdbcTemplate;

    @MockitoBean
    protected JavaMailSender mailSender;

    @MockitoSpyBean
    protected MailerService mailerService;

    @Autowired
    protected AccountRepository accountRepository;

    @Autowired
    protected TotpSecretProtectorService totpSecretProtector;

    @DynamicPropertySource
    public static void secretKey(DynamicPropertyRegistry registry) throws Exception {
        registry.add("spm.pgp.secret-key-file-path", () -> secretKeyFile().toString());
        registry.add("spm.pgp.secret-key-passphrase", () -> SECRET_KEY_PASSPHRASE);
    }

    private static synchronized Path secretKeyFile() {
        if (secretKeyFile == null) {
            try {
                secretKeyFile = Files.createTempFile("api-test-pgp-secret-key-" + UUID.randomUUID(), ".asc");
                secretKeyFile.toFile().deleteOnExit();
                PgpTestKeys.writeSecretKey(secretKeyFile,
                        PgpTestKeys.generateSecretKey(SECRET_KEY_PASSPHRASE, "secure-password-manager-test"), true);
            } catch (Exception e) {
                throw new IllegalStateException("Unable to generate the PGP secret key for the API tests.", e);
            }
        }
        return secretKeyFile;
    }

    @BeforeEach
    public void cleanDatabase() {
        List<String> tables = jdbcTemplate.queryForList(
                "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()"
                        + " AND tablename <> 'flyway_schema_history'",
                String.class);
        jdbcTemplate.execute("TRUNCATE TABLE " + String.join(", ", tables) + " CASCADE");
    }

    @BeforeEach
    public void stubMailSender() {
        when(mailSender.createMimeMessage()).thenAnswer(_ -> new MimeMessage(Session.getInstance(new Properties())));
    }

    protected ApiClient client() {
        return new ApiClient(mockMvc, objectMapper);
    }

    // --- Account ---

    protected Account createAccount(String email) {
        SrpTestClient.Credentials credentials = SrpTestClient.generateCredentials(email, PASSWORD);
        return accountRepository.save(Account.builder()
                .email(email)
                .srpSalt(credentials.salt())
                .srpVerifier(credentials.verifier())
                .build());
    }

    protected ResultActions completeLogin(ApiClient client, String email, String password) throws Exception {
        JsonNode init = client.json(client.post("/api/v1/auth/login/init", Map.of(LoginInitRequest.Fields.email, email))
                .andExpect(status().isOk()));

        SrpTestClient.Proof proof = SrpTestClient.respond(
                email,
                init.get(LoginInitResponse.Fields.salt).asString(),
                password,
                init.get(LoginInitResponse.Fields.serverPublicValue).asString());

        return client.post("/api/v1/auth/login/complete", Map.of(
                LoginCompleteRequest.Fields.clientPublicValue, proof.clientPublicValue(),
                LoginCompleteRequest.Fields.clientEvidenceMessage, proof.clientEvidenceMessage()))
                .andExpect(status().isOk())
                .andExpect(result -> {
                    JsonNode response = objectMapper.readTree(result.getResponse().getContentAsString());
                    String serverEvidenceMessage = response
                            .get(LoginCompleteResponse.Fields.serverEvidenceMessage)
                            .asString();

                    assertTrue(proof.verifyServer(serverEvidenceMessage),
                            "Server evidence message verification failed.");
                });
    }

    protected ApiClient login(String email) throws Exception {
        ApiClient client = client();
        completeLogin(client, email, PASSWORD);
        return client;
    }

    protected ApiClient loginPending(String email) throws Exception {
        ApiClient client = client();
        JsonNode response = client.json(completeLogin(client, email, PASSWORD));
        assertTrue(response.get(LoginCompleteResponse.Fields.twoFactorRequired).asBoolean(),
                "The login was expected to wait on 2FA.");
        return client;
    }

    // --- Two-factor authentication ---

    protected String enableTotp(Account account) {
        String secret = Rfc4648Base32.encode(new byte[] {
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 });
        account.setEncryptedTotpSecret(totpSecretProtector.protect(account, secret));
        accountRepository.save(account);
        return secret;
    }

    // --- Mailing ---

    protected void disableMailing() {
        doReturn(false).when(mailerService).isEnabled();
    }

    protected void assertNoMailSent() {
        assertFalse(mockingDetails(mailSender).getInvocations().stream()
                .anyMatch(invocation -> invocation.getMethod().getName().equals("send")),
                "An email was sent.");
    }

    protected String lastSentCode(String toAddress) throws Exception {
        ArgumentCaptor<MimeMessage> captor = ArgumentCaptor.forClass(MimeMessage.class);
        verify(mailSender, atLeastOnce()).send(captor.capture());

        List<MimeMessage> messages = captor.getAllValues();
        MimeMessage message = messages.get(messages.size() - 1);
        assertEquals(
                toAddress,
                message.getAllRecipients()[0].toString(),
                "The last email was sent to a different address.");

        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        message.writeTo(raw);
        String plainText = plainTextOf(
                new MimeMessage(Session.getInstance(new Properties()), new ByteArrayInputStream(raw.toByteArray())));

        Matcher matcher = EMAIL_VERIFICATION_CODE_IN_EMAIL_PATTERN.matcher(plainText);
        assertTrue(matcher.find(), "The email does not contain a verification code.");
        return matcher.group(1);
    }

    protected int sentMailCount() {
        return (int) mockingDetails(mailSender).getInvocations().stream()
                .filter(invocation -> invocation.getMethod().getName().equals("send"))
                .count();
    }

    private static String plainTextOf(Part part) throws Exception {
        if (part.isMimeType("text/plain")) {
            return (String) part.getContent();
        }
        if (part.getContent() instanceof Multipart multipart) {
            for (int i = 0; i < multipart.getCount(); i++) {
                BodyPart bodyPart = multipart.getBodyPart(i);
                String text = plainTextOf(bodyPart);
                if (text != null) {
                    return text;
                }
            }
        }
        return null;
    }
}
