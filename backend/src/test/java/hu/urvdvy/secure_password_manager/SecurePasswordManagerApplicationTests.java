package hu.urvdvy.secure_password_manager;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.UUID;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.testsupport.PgpTestKeys;

@SpringBootTest
@ActiveProfiles(ProfileValidator.PROFILE_TEST)
@TestPropertySource("classpath:application-test.properties")
class SecurePasswordManagerApplicationTests {

	private static final String SECRET_KEY_PASSPHRASE = "a-very-strong-PASSPHRASE-for-testing";

	private static Path secretKeyFile;

	@DynamicPropertySource
	public static void secretKey(DynamicPropertyRegistry registry) throws Exception {
		secretKeyFile = Files.createTempFile("test-pgp-secret-key-" + UUID.randomUUID(), ".asc");
		PgpTestKeys.writeSecretKey(secretKeyFile,
				PgpTestKeys.generateSecretKey(SECRET_KEY_PASSPHRASE, "secure-password-manager-test"), true);

		registry.add("spm.pgp.secret-key-file-path", secretKeyFile::toString);
		registry.add("spm.pgp.secret-key-passphrase", () -> SECRET_KEY_PASSPHRASE);
	}

	@Test
	public void contextLoads() {
	}

	@AfterAll
	public static void deleteTheSecretKeyGeneratedForTheTestProfile() {
		try {
			Files.deleteIfExists(secretKeyFile);
		} catch (IOException e) {
			throw new UncheckedIOException("Unable to delete the generated test PGP secret key.", e);
		}
	}
}
