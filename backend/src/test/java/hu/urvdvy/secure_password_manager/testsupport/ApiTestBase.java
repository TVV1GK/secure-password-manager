package hu.urvdvy.secure_password_manager.testsupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Properties;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.BeforeEach;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.session.SessionRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.transaction.support.TransactionTemplate;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.configurations.properties.LoginProperties;
import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.configurations.security.PendingTwoFactorAuthenticationToken;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.mail.MailerService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.Rfc4648Base32;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeServiceImpl;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpSecretProtectorService;
import jakarta.mail.BodyPart;
import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import jakarta.servlet.http.Cookie;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles(ProfileValidator.PROFILE_TEST)
@TestPropertySource("classpath:application-test.properties")
@Import({ EmailVerificationTokenIssuer.class, VaultSeeder.class })
public abstract class ApiTestBase {

    private static final String SECRET_KEY_PASSPHRASE = "a-very-strong-PASSPHRASE-for-testing";

    protected static final String EMAIL = "test@example.com";
    protected static final String PASSWORD = "a-very-strong-PASSWORD-for-testing";

    protected static final String TOTP_SECRET = Rfc4648Base32.encode(new byte[] {
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20 });

    private static final Pattern EMAIL_VERIFICATION_CODE_IN_EMAIL_PATTERN = Pattern
            .compile("(?m)^\\s*(\\d{" + EmailVerificationService.CODE_LENGTH + "})\\s*$");

    protected static final String SESSION_COOKIE_NAME = "SESSION";
    private static final String TOTP_HMAC_ALGORITHM = (String) ReflectionTestUtils.getField(TotpCodeServiceImpl.class,
            TotpCodeServiceImpl.Fields.HMAC_ALGORITHM);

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

    @Autowired
    protected TransactionTemplate transactionTemplate;

    @Autowired
    protected LoginProperties loginProperties;

    @Autowired
    private SessionRepository<? extends org.springframework.session.Session> sessionRepository;

    @Autowired
    protected RecoveryCodeService recoveryCodeService;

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

    protected Account reload(Account account) {
        return accountRepository.findById(account.getId()).orElseThrow();
    }

    // --- Session ---

    protected ApiClient login(String email) {
        return clientWithSession(new PreAuthenticatedAuthenticationToken(principalOf(email), null, List.of()));
    }

    protected ApiClient loginPending(String email) {
        return clientWithSession(new PendingTwoFactorAuthenticationToken(
                principalOf(email), Instant.now().plus(loginProperties.timeout())));
    }

    private AccountPrincipal principalOf(String email) {
        Account account = transactionTemplate.execute(_ -> accountRepository.findByEmail(email).orElseThrow());
        return new AccountPrincipal(account.getId(), account.getEmail());
    }

    protected String sessionIdOf(ApiClient client) {
        for (Cookie cookie : client.getCookies()) {
            if (cookie.getName().equals(SESSION_COOKIE_NAME)) {
                return new String(Base64.getDecoder().decode(cookie.getValue()),
                        StandardCharsets.UTF_8);
            }
        }
        throw new IllegalStateException("The client does not have a session cookie.");
    }

    protected ApiClient clientWithSession(Authentication authentication) {
        ApiClient client = client();
        attachNewSession(client, authentication);
        return client;
    }

    protected ApiClient clientWithSession() {
        return clientWithSession(null);
    }

    private String attachNewSession(ApiClient client, Authentication authentication) {
        String sessionId = saveSession(sessionRepository, authentication);
        client.storeCookies(new Cookie(SESSION_COOKIE_NAME,
                Base64.getEncoder().encodeToString(sessionId.getBytes(StandardCharsets.UTF_8))));
        return sessionId;
    }

    private static <S extends org.springframework.session.Session> String saveSession(
            SessionRepository<S> repository, Authentication authentication) {
        S session = repository.createSession();
        if (authentication != null) {
            session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                    new SecurityContextImpl(authentication));
        }
        repository.save(session);
        return session.getId();
    }

    protected void setSessionAttribute(ApiClient client, String name, Object value) {
        updateSession(sessionRepository, sessionIdOf(client), session -> session.setAttribute(name, value));
    }

    protected boolean sessionExists(String sessionId) {
        return sessionRepository.findById(sessionId) != null;
    }

    protected <T> T sessionAttributeOf(ApiClient client, String name) {
        return sessionRepository.findById(sessionIdOf(client)).getAttribute(name);
    }

    private static <S extends org.springframework.session.Session> void updateSession(
            SessionRepository<S> repository, String sessionId, Consumer<S> change) {
        S session = repository.findById(sessionId);
        change.accept(session);
        repository.save(session);
    }

    // --- Two-factor authentication ---

    protected String enableTotp(Account account) {
        String secret = TOTP_SECRET;
        account.setEncryptedTotpSecret(totpSecretProtector.protect(account, secret));
        accountRepository.save(account);
        return secret;
    }

    protected void enableEmailTwoFactor(Account account) {
        account.setEmailTwoFactorEnabled(true);
        accountRepository.save(account);
    }

    protected List<String> issueRecoveryCodes(Account account) {
        return recoveryCodeService.regenerate(account);
    }

    protected static String totpCode(String secret, Instant at) throws Exception {
        TimeBasedOneTimePasswordGenerator generator = new TimeBasedOneTimePasswordGenerator(
                Duration.ofSeconds(TotpCodeService.TIME_STEP), TotpCodeService.DIGITS, TOTP_HMAC_ALGORITHM);
        return generator.generateOneTimePasswordString(
                new SecretKeySpec(Rfc4648Base32.decodeStrict(secret), TOTP_HMAC_ALGORITHM), at);
    }

    protected static String totpCode(String secret) throws Exception {
        return totpCode(secret, Instant.now());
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
