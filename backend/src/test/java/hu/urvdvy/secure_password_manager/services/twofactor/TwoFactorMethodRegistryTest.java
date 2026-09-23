package hu.urvdvy.secure_password_manager.services.twofactor;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.Test;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptPolicy;

public class TwoFactorMethodRegistryTest {

    private final LocalizationService ls = mock(LocalizationService.class);

    private static TwoFactorMethod method(String name) {
        return method(name, true, null);
    }

    private static TwoFactorMethod method(String name, boolean enabled, TwoFactorAttemptPolicy policy) {
        return new TwoFactorMethod() {
            @Override
            public String getMethodName() {
                return name;
            }

            @Override
            public boolean isEnabled(Account account) {
                return enabled;
            }

            @Override
            public TwoFactorVerificationResult verify(Account account, String code) {
                return TwoFactorVerificationResult.MISMATCH;
            }

            @Override
            public void disable(Account account) {
            }

            @Override
            public String getDisabledMessage() {
                return "";
            }

            @Override
            public String getCodeReusedMessage() {
                return "";
            }

            @Override
            public String getCodeMismatchMessage() {
                return "";
            }

            @Override
            public TwoFactorAttemptPolicy getAttemptPolicy() {
                return policy;
            }
        };
    }

    @Test
    public void aMethodIsFoundByTheNameItReports() {
        TwoFactorMethod totp = method("TOTP");
        TwoFactorMethodRegistry registry = new TwoFactorMethodRegistry(
                List.of(totp, method("RECOVERY_CODE")), ls);

        assertSame(totp, registry.require("TOTP"));
        assertSame(totp, registry.require("totp"), "The name of a method must be resolved without regard to case.");
        assertEquals(2, registry.all().size(), "Every registered method has to be listed.");
        assertEquals(Set.of("TOTP", "RECOVERY_CODE"), registry.names(),
                "The registry has to expose the names of the methods it was built from.");
    }

    @Test
    public void anUnknownOrBlankNameIsRejected() {
        when(ls.t("error.twoFactor.methodNotSupported")).thenReturn("Unknown method.");
        TwoFactorMethodRegistry registry = new TwoFactorMethodRegistry(
                List.of(method("TOTP"), method("RECOVERY_CODE")), ls);

        ApiException unknown = assertThrows(ApiException.class, () -> registry.require("SMS"));
        assertEquals(400, unknown.getStatusCode().value());
        assertEquals("Unknown method.", unknown.getReason());

        assertEquals("Unknown method.", assertThrows(ApiException.class, () -> registry.require("   ")).getReason(),
                "A blank method name must be answered like an unknown one instead of being looked up.");
    }

    @Test
    public void onlyEnabledMethodsAreListedForAnAccount() {
        TwoFactorMethod enabled = method("TOTP");
        TwoFactorMethod disabled = method("RECOVERY_CODE", false, null);
        TwoFactorMethodRegistry registry = new TwoFactorMethodRegistry(List.of(enabled, disabled), ls);

        assertEquals(List.of(enabled), registry.enabledFor(Account.builder().build()));
    }

    @Test
    public void aMethodWithoutAnAttemptPolicyIsUnrestrictedByDefault() {
        TwoFactorAttemptPolicy recoveryCodePolicy = new TwoFactorAttemptPolicy(Duration.ofMinutes(10), 5);
        TwoFactorMethod unrestricted = method("TOTP");
        TwoFactorMethod restricted = method("RECOVERY_CODE", true, recoveryCodePolicy);

        assertNull(unrestricted.getAttemptPolicy(),
                "A method that does not override the attempt policy must not restrict anything.");
        assertSame(recoveryCodePolicy, restricted.getAttemptPolicy(),
                "A method that overrides the attempt policy must hand it out.");
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void aMethodWithoutANameIsRejected() {
        assertThrows(IllegalStateException.class, () -> new TwoFactorMethodRegistry(List.of(method("  ")), ls));
        assertThrows(IllegalStateException.class, () -> new TwoFactorMethodRegistry(List.of(method(null)), ls));
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void twoMethodsClaimingTheSameNameAreRejected() {
        assertThrows(IllegalStateException.class,
                () -> new TwoFactorMethodRegistry(List.of(method("TOTP"), method("TOTP")), ls));
    }

    @Test
    public void aRegistryWithoutAnyMethodStaysEmptyInsteadOfRefusingToStart() {
        TwoFactorMethodRegistry registry = new TwoFactorMethodRegistry(List.of(), ls);

        assertEquals(List.of(), registry.all(),
                "An application with no two-factor method configured must still be able to start.");
        assertEquals(Set.of(), registry.names(), "An empty registry has no name to resolve.");
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void aRecoveryCodeMethodIsRequiredAsSoonAsAnotherMethodIsPresent() {
        assertThrows(IllegalStateException.class,
                () -> new TwoFactorMethodRegistry(List.of(method("TOTP")), ls),
                "Recovery codes are the fallback of another method, so they cannot be left out.");
        assertThrows(IllegalStateException.class,
                () -> new TwoFactorMethodRegistry(List.of(method("TOTP"), method("SMS")), ls),
                "Recovery codes must be present next to every other method, not just next to TOTP.");
    }
}
