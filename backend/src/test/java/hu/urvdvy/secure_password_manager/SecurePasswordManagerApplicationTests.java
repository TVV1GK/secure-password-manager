package hu.urvdvy.secure_password_manager;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;

@SpringBootTest
@ActiveProfiles("test")
@TestPropertySource("classpath:application-test.properties")
class SecurePasswordManagerApplicationTests {

	@Value("${spm.pgp.signing-key-file:}")
	private String signingKeyFile;

	@Test
	public void contextLoads() {
	}

	@AfterEach
	public void deleteTheSigningKeyGeneratedForTheTestProfile() {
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
