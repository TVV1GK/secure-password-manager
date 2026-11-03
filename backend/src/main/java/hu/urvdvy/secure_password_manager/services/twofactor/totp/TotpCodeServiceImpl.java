package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.apache.commons.lang3.StringUtils.trimToNull;

import java.net.URLEncoder;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.stereotype.Service;

import com.eatthepath.otp.TimeBasedOneTimePasswordGenerator;

import hu.urvdvy.secure_password_manager.configurations.properties.TotpProperties;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import lombok.experimental.FieldNameConstants;

@Service
@FieldNameConstants(onlyExplicitlyIncluded = true)
public class TotpCodeServiceImpl implements TotpCodeService {

    @FieldNameConstants.Include
    private static final String HMAC_ALGORITHM = "HmacSHA1";

    @FieldNameConstants.Include
    private static final String URI_ALGORITHM_NAME = "SHA1";

    private final TotpProperties totpProperties;
    private final SecretGeneratorService secretGeneratorService;
    private final TotpUsedTimeStepService totpUsedTimeStepService;
    private final TimeBasedOneTimePasswordGenerator totpGenerator;

    public TotpCodeServiceImpl(
            TotpProperties totpProperties,
            SecretGeneratorService secretGeneratorService,
            TotpUsedTimeStepService totpUsedTimeStepService) {
        this.totpProperties = totpProperties;
        this.secretGeneratorService = secretGeneratorService;
        this.totpUsedTimeStepService = totpUsedTimeStepService;
        try {
            this.totpGenerator = new TimeBasedOneTimePasswordGenerator(
                    Duration.ofSeconds(TIME_STEP), DIGITS, HMAC_ALGORITHM);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(HMAC_ALGORITHM + " algorithm is not available.", e);
        }
    }

    @Override
    public TotpEnrollment generateEnrollment(String email) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("The email must not be blank.");
        }

        String secret = Rfc4648Base32.encode(secretGeneratorService.generateRandomBytes(SECRET_BYTES));

        return new TotpEnrollment(secret, buildProvisioningUri(email, secret));
    }

    @Override
    public TwoFactorVerificationResult verify(Account account, String secret, String code) {
        Objects.requireNonNull(account, "The account the code is submitted for must not be null.");

        if (secret == null || secret.isBlank()) {
            return TwoFactorVerificationResult.MISMATCH;
        }
        String normalizedCode = normalizeCode(code);
        if (normalizedCode == null || normalizedCode.length() != DIGITS) {
            return TwoFactorVerificationResult.MISMATCH;
        }

        SecretKey key;
        try {
            key = new SecretKeySpec(Rfc4648Base32.decodeStrict(secret), HMAC_ALGORITHM);
        } catch (IllegalArgumentException _) {
            return TwoFactorVerificationResult.MISMATCH;
        }

        Instant now = Instant.now();
        Duration timeStepDuration = Duration.ofSeconds(TIME_STEP);
        long currentTimeStep = now.getEpochSecond() / TIME_STEP;
        TwoFactorVerificationResult result = TwoFactorVerificationResult.MISMATCH;
        for (int offset = -WINDOW; offset <= WINDOW; offset++) {
            long timeStep = currentTimeStep + offset;
            if (matchesCodeAt(key, now.plus(timeStepDuration.multipliedBy(offset)), normalizedCode)
                    && result == TwoFactorVerificationResult.MISMATCH) {
                result = totpUsedTimeStepService.claim(account, timeStep)
                        ? TwoFactorVerificationResult.MATCHED
                        : TwoFactorVerificationResult.REUSED;
            }
        }

        return result;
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
