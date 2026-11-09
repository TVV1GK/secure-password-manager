package hu.urvdvy.secure_password_manager;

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

	@DynamicPropertySource
	public static void secretKey(DynamicPropertyRegistry registry) throws Exception {
		String secretKeyBase64 = PgpTestKeys.encodeSecretKeyBase64(
				PgpTestKeys.generateSecretKey(SECRET_KEY_PASSPHRASE, "secure-password-manager-test"));

		registry.add("spm.pgp.secret-key-file-path", () -> "");
		registry.add("spm.pgp.secret-key-base64", () -> secretKeyBase64);
		registry.add("spm.pgp.secret-key-passphrase", () -> SECRET_KEY_PASSPHRASE);
	}

	@Test
	public void contextLoads() {
	}
}
