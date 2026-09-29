package hu.urvdvy.secure_password_manager;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.configurations.security.PgpTestKeys;

@SpringBootTest
@ActiveProfiles(ProfileValidator.PROFILE_TEST)
@TestPropertySource("classpath:application-test.properties")
class SecurePasswordManagerApplicationTests {

	private static final String SIGNING_KEY_PASSPHRASE = "a-very-strong-PASSPHRASE-for-testing";

	private static Path signingKeyFile;

	@DynamicPropertySource
	public static void signingKey(DynamicPropertyRegistry registry) throws Exception {
		signingKeyFile = Files.createTempFile("test-pgp-signing-key", ".asc");
		PgpTestKeys.writeSigningKey(signingKeyFile,
				PgpTestKeys.generateSigningKey(SIGNING_KEY_PASSPHRASE, "secure-password-manager-test"), true);

		registry.add("spm.pgp.signing-key-file", signingKeyFile::toString);
		registry.add("spm.pgp.signing-key-passphrase", () -> SIGNING_KEY_PASSPHRASE);
	}

	@Test
	public void contextLoads() {
	}

	@AfterAll
	public static void deleteTheSigningKeyGeneratedForTheTestProfile() {
		try {
			Files.deleteIfExists(signingKeyFile);
		} catch (IOException e) {
			throw new UncheckedIOException("Unable to delete the generated test PGP signing key.", e);
		}
	}
}
