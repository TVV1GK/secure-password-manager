package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import java.net.URLEncoder;
import static java.nio.charset.StandardCharsets.UTF_8;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import static org.apache.commons.lang3.StringUtils.trimToNull;
import org.springframework.stereotype.Service;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;

import hu.urvdvy.secure_password_manager.configurations.properties.TotpProperties;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;

@Service
public class TotpCodeService {

    public static final int TIME_STEP = 30;
    public static final int DIGITS = 6;
    public static final int WINDOW = 1;
    private static final String HMAC_ALGORITHM = "HmacSHA1";
    private static final String URI_ALGORITHM_NAME = "SHA1";
    private static final int SECRET_BYTES = 20;

    private final TotpProperties totpProperties;
    private final SecretGeneratorService secretGeneratorService;
    private final TimeBasedOneTimePasswordGenerator totpGenerator;

    public TotpCodeService(TotpProperties totpProperties, SecretGeneratorService secretGeneratorService) {
        this.totpProperties = totpProperties;
        this.secretGeneratorService = secretGeneratorService;
        try {
            this.totpGenerator = new TimeBasedOneTimePasswordGenerator(
                    Duration.ofSeconds(TIME_STEP), DIGITS, HMAC_ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(HMAC_ALGORITHM + " algorithm is not available.", e);
        }
    }

    public TotpEnrollment generateEnrollment(String email) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("The email must not be blank.");
        }

        String secret = Base32Preprocessor.encode(secretGeneratorService.generateRandomBytes(SECRET_BYTES));

        return new TotpEnrollment(secret, buildProvisioningUri(email, secret));
    }

    public boolean verify(String secret, String code) {
        if (secret == null || secret.isBlank()) {
            return false;
        }
        String normalizedCode = normalizeCode(code);
        if (normalizedCode == null || normalizedCode.length() != DIGITS) {
            return false;
        }

        SecretKey key;
        try {
            key = new SecretKeySpec(Base32Preprocessor.decodeStrict(secret), HMAC_ALGORITHM);
        } catch (IllegalArgumentException _) {
            return false;
        }

        Instant now = Instant.now();
        Duration timeStep = Duration.ofSeconds(TIME_STEP);
        boolean matches = false;
        for (int step = -WINDOW; step <= WINDOW; step++) {
            matches |= matchesCodeAt(key, now.plus(timeStep.multipliedBy(step)), normalizedCode);
        }

        return matches;
    }

    private boolean matchesCodeAt(SecretKey key, Instant instant, String code) {
        try {
            return totpGenerator.generateOneTimePasswordString(key, instant).equals(code);
        } catch (InvalidKeyException _) {
            return false;
        }
    }

    private String buildProvisioningUri(String email, String secret) {
        String issuer = totpProperties.issuer();
        String label = urlEncode(issuer) + ":" + urlEncode(email);

        return "otpauth://totp/" + label
                + "?secret=" + urlEncode(secret)
                + "&issuer=" + urlEncode(issuer)
                + "&algorithm=" + URI_ALGORITHM_NAME
                + "&digits=" + DIGITS
                + "&period=" + TIME_STEP;
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, UTF_8).replace("+", "%20");
    }

    private static String normalizeCode(String code) {
        if (code == null) {
            return null;
        }

        String normalized = code.replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        return trimToNull(normalized);
    }
}
