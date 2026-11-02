package hu.urvdvy.secure_password_manager.testsupport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles(ProfileValidator.PROFILE_TEST)
@TestPropertySource("classpath:application-test.properties")
public abstract class ApiTestBase {

    private static final String SECRET_KEY_PASSPHRASE = "a-very-strong-PASSPHRASE-for-testing";

    private static Path secretKeyFile;

    @Autowired
    protected MockMvc mockMvc;

    @Autowired
    protected ObjectMapper objectMapper;

    @Autowired
    protected JdbcTemplate jdbcTemplate;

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

    protected ApiClient client() {
        return new ApiClient(mockMvc, objectMapper);
    }
}
