package hu.urvdvy.secure_password_manager.services.twofactor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.TotpProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorProperties;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorServiceImpl;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.Rfc4648Base32;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpCodeServiceImpl;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpEnrollment;

public class TotpCodeServiceTest {

    private static final String FAKE_SALT_SECRET_KEY = "a-very-strong-FAKE-SALT-SECRET-KEY-for-testing";
    private static final String SECRET_HASH_KEY = "a-very-strong-SECRET-HASH-KEY-for-testing";
    private static final String SECRET_ENCRYPTION_KEY = "a-very-strong-SECRET-ENCRYPTION-KEY-for-testing";
    private static final String ISSUER = "Secure Password Manager";
    private static final Duration TIME_STEP = Duration.ofSeconds(30);
    private static final int DIGITS = 6;
    private static final TwoFactorProperties.Attempts ATTEMPTS =
            new TwoFactorProperties.Attempts(Duration.ofSeconds(30), 5);

    private static TotpCodeService service() {
        return new TotpCodeServiceImpl(
                new TotpProperties(ISSUER, ATTEMPTS),
                new SecretGeneratorServiceImpl(
                        new SecurityProperties(FAKE_SALT_SECRET_KEY, SECRET_HASH_KEY, SECRET_ENCRYPTION_KEY)));
    }

    private static String hotp(byte[] key, long counter) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        byte[] hash = mac.doFinal(ByteBuffer.allocate(8).putLong(counter).array());

        int offset = hash[hash.length - 1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);

        return String.format("%0" + DIGITS + "d", binary % 1_000_000);
    }

    private static String codeAt(Instant instant, String base32Secret) throws Exception {
        return hotp(
                Rfc4648Base32.decode(base32Secret),
                instant.getEpochSecond() / TIME_STEP.toSeconds());
    }

    private static String secretOf() {
        return Rfc4648Base32.encode(new byte[20]);
    }

    private static byte[] seedOf() {
        return new byte[20];
    }

    @Test
    public void thePinnedVectorComesOutOfTheRfcConstructionWithALeadingZero() throws Exception {
        assertEquals("073348", hotp(new byte[20], 2),
                "Time step two of the all zero seed must produce the pinned vector, a code with a leading zero.");
    }

    @Test
    public void acceptsTheCodeDerivedFromAnEnrolledSecretAtTheCurrentTimeStep() throws Exception {
        TotpCodeService service = service();
        TotpEnrollment enrollment = service.generateEnrollment("someone@example.com");

        assertTrue(service.verify(enrollment.secret(), codeAt(Instant.now(), enrollment.secret())),
                "A code derived from the generated secret must verify.");
    }

    @Test
    public void acceptsThePrecedingAndFollowingTimeStep() throws Exception {
        TotpCodeService service = service();
        Instant now = Instant.now();
        long step = now.getEpochSecond() / TIME_STEP.toSeconds();

        assertTrue(service.verify(secretOf(), hotp(seedOf(), step - 1)),
                "A code from the previous time step must be accepted inside the drift window.");
        assertTrue(service.verify(secretOf(), hotp(seedOf(), step + 1)),
                "A code from the next time step must be accepted inside the drift window.");
    }

    @Test
    public void rejectsCodesOutsideTheDriftWindow() throws Exception {
        TotpCodeService service = service();
        long step = Instant.now().getEpochSecond() / TIME_STEP.toSeconds();

        assertFalse(service.verify(secretOf(), hotp(seedOf(), step - 2)),
                "A code two time steps old must be rejected, the window is one step either way.");
        assertFalse(service.verify(secretOf(), hotp(seedOf(), step + 2)),
                "A code two time steps ahead must be rejected, the window is one step either way.");
    }

    @Test
    public void rejectsACodeThatOnlyCarriesTheSameNumberAsTheValidOne() throws Exception {
        TotpCodeService service = service();
        String validCode = codeAt(Instant.now(), secretOf());
        String sameNumberWrittenDifferently = validCode.startsWith("0")
                ? validCode.substring(1)
                : "0" + validCode;

        assertFalse(service.verify(secretOf(), sameNumberWrittenDifferently),
                "Only the exact digits of the code the client derived may verify, " + sameNumberWrittenDifferently
                        + " carries the same number as " + validCode + " but is not that code.");
    }

    @Test
    public void rejectsACodeThatIsNotSixDigits() throws Exception {
        TotpCodeService service = service();
        String validCode = codeAt(Instant.now(), secretOf());

        assertFalse(service.verify(secretOf(), validCode.substring(0, 5)),
                "A truncated code must not be accepted.");
        assertFalse(service.verify(secretOf(), validCode + "7"),
                "A code longer than six digits must not be accepted.");
        assertFalse(service.verify(secretOf(), ""), "An empty code must not be accepted.");
        assertFalse(service.verify(secretOf(), null), "A missing code must not be accepted.");
    }

    @Test
    public void rejectsNonDigitAndMalformedInputInsteadOfFailing() {
        TotpCodeService service = service();

        assertFalse(service.verify(secretOf(), "abcdef"), "Letters must not be accepted as a TOTP code.");
        assertFalse(service.verify(secretOf(), "12a456"), "A code with a stray letter must be rejected.");
        assertFalse(service.verify("not-base32!", "123456"),
                "An unusable stored secret must be a failed verification, not an error.");
        assertFalse(service.verify(null, "123456"), "A missing secret must not verify anything.");
        assertFalse(service.verify("", "123456"), "A blank secret must not verify anything.");
    }

    @Test
    public void acceptsTheCodeFormattedWithTheSeparatorAClientMayInsert() throws Exception {
        TotpCodeService service = service();
        String validCode = codeAt(Instant.now(), secretOf());

        assertTrue(service.verify(secretOf(), validCode.substring(0, 3) + " " + validCode.substring(3)),
                "A code typed with the separator a client displays must normalise back to the same digits.");
        assertTrue(service.verify(secretOf(), validCode.substring(0, 3) + "-" + validCode.substring(3)),
                "The hyphen a client may display must normalise away as well.");
        assertFalse(service.verify(secretOf(), validCode.substring(0, 3) + "x" + validCode.substring(3)),
                "Normalising must not turn a code carrying something else into a valid one.");
    }

    @Test
    public void generatesAUniqueTwentyByteSecretAsBase32AndAProvisioningUri() {
        TotpCodeService service = service();

        TotpEnrollment first = service.generateEnrollment("someone@example.com");
        TotpEnrollment second = service.generateEnrollment("someone@example.com");

        assertNotEquals(first.secret(), second.secret(), "Every enrolment must get a fresh shared secret.");
        assertEquals(32, first.secret().length(), "A 160 bit secret is 32 Base32 characters.");
        assertEquals(20, Rfc4648Base32.decode(first.secret()).length, "The secret must decode back to 160 bits.");
        assertTrue(first.provisioningUri().startsWith("otpauth://totp/"),
                "The provisioning URI must be an otpauth TOTP URI for authenticator applications to scan.");
        assertTrue(first.provisioningUri().contains("secret=" + first.secret()),
                "The provisioning URI must carry the shared secret.");
        assertTrue(first.provisioningUri().contains("issuer=Secure%20Password%20Manager"),
                "The provisioning URI must carry the configured issuer, percent encoded.");
        assertTrue(first.provisioningUri().contains("algorithm=SHA1"),
                "The provisioning URI must state the algorithm the server verifies with.");
        assertTrue(first.provisioningUri().contains("digits=6") && first.provisioningUri().contains("period=30"),
                "The provisioning URI must state the parameters the authenticator application has to use.");
    }

    @Test
    public void generatedSecretIsAcceptedByAnIndependentTotpImplementation() throws Exception {
        TotpCodeService service = service();
        TotpEnrollment enrollment = service.generateEnrollment("someone@example.com");

        assertTrue(service.verify(enrollment.secret(), codeAt(Instant.now(), enrollment.secret())),
                "A code derived from the generated secret must verify.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void refusesToGenerateAnEnrollmentWithoutAnAccountToLabelItWith() {
        TotpCodeService service = service();

        assertThrows(IllegalArgumentException.class, () -> service.generateEnrollment(null),
                "The provisioning URI has to name the account, so a missing email cannot be enrolled.");
        assertThrows(IllegalArgumentException.class, () -> service.generateEnrollment("  "),
                "A blank email cannot label the enrolment either.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void theIssuerIsRequired() {
        assertThrows(IllegalArgumentException.class, () -> new TotpProperties(null, ATTEMPTS),
                "A missing issuer must not start the application.");
        assertThrows(IllegalArgumentException.class, () -> new TotpProperties("   ", ATTEMPTS),
                "A blank issuer must not start the application.");
        assertThrows(IllegalArgumentException.class, () -> new TotpProperties(ISSUER, null),
                "A missing attempt policy must not start the application.");
    }
}
