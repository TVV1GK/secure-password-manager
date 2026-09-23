package hu.urvdvy.secure_password_manager;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.configurations.properties.PgpProperties;

@SpringBootTest
@ActiveProfiles(ProfileValidator.PROFILE_TEST)
@TestPropertySource("classpath:application-test.properties")
class SecurePasswordManagerApplicationTests {

    @Autowired
	private PgpProperties pgpProperties;

	@Test
	public void contextLoads() {
	}

	@AfterEach
	public void deleteTheSigningKeyGeneratedForTheTestProfile() {
		String signingKeyFile = pgpProperties.signingKeyFile();
		if (signingKeyFile == null || signingKeyFile.isBlank()) {
			return;
		}

		try {
			Files.deleteIfExists(Path.of(signingKeyFile));
		} catch (IOException e) {
			throw new UncheckedIOException("Unable to delete the generated test PGP signing key.", e);
		}
	}
}
