package hu.urvdvy.secure_password_manager.services.twofactor;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import hu.urvdvy.secure_password_manager.dtos.twofactor.DisableTwoFactorRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRequest;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import tools.jackson.databind.DatabindException;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.module.SimpleModule;

public class TwoFactorMethodDeserializerTest {

    private static TwoFactorMethod method(String name) {
        return new TwoFactorMethod() {
            @Override
            public String getMethodName() {
                return name;
            }

            @Override
            public boolean isEnabled(Account account) {
                return true;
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
        };
    }

    private static JsonMapper mapperResolving(TwoFactorMethod... methods) {
        LocalizationService ls = mock(LocalizationService.class);
        when(ls.t("error.twoFactor.methodNotSupported")).thenReturn("Unknown method.");

        // A registry only accepts another method next to the recovery code fallback.
        List<TwoFactorMethod> registered = new ArrayList<>(List.of(methods));
        boolean recoveryCodeIsRegistered = registered.stream()
                .anyMatch(method -> TwoFactorMethodRegistry.RECOVERY_CODE_METHOD_NAME.equals(method.getMethodName()));
        if (!recoveryCodeIsRegistered) {
            registered.add(method(TwoFactorMethodRegistry.RECOVERY_CODE_METHOD_NAME));
        }

        TwoFactorMethodRegistry registry = new TwoFactorMethodRegistry(registered, ls);
        SimpleModule module = new SimpleModule();
        module.addDeserializer(TwoFactorMethod.class, new TwoFactorMethodDeserializer(registry));

        return JsonMapper.builder().addModule(module).build();
    }

    @Test
    public void theMethodNameOfTheRequestBodyIsResolvedToItsImplementation() {
        TwoFactorMethod totp = method("TOTP");

        TwoFactorRequest request = mapperResolving(totp)
                .readValue("{\"method\":\"TOTP\",\"code\":\"123456\"}", TwoFactorRequest.class);

        assertSame(totp, request.method());
        assertEquals("123456", request.code());
    }

    @Test
    public void theDisableRequestIsResolvedTheSameWay() {
        TwoFactorMethod recoveryCodes = method("RECOVERY_CODE");

        DisableTwoFactorRequest request = mapperResolving(recoveryCodes)
                .readValue("{\"method\":\"RECOVERY_CODE\"}", DisableTwoFactorRequest.class);

        assertSame(recoveryCodes, request.method());
    }

    @Test
    public void anUnknownMethodNameFailsTheBinding() {
        JsonMapper mapper = mapperResolving(method("TOTP"));

        DatabindException thrown = assertThrows(
                DatabindException.class,
                () -> mapper.readValue("{\"method\":\"SMS\",\"code\":\"123456\"}", TwoFactorRequest.class));

        assertTrue(thrown.getMessage().contains("\"method\""),
                "The failure has to point at the request field the client sent, but the message was: "
                        + thrown.getMessage());
    }

    @Test
    public void aMethodThatIsNotAStringFailsTheBinding() {
        JsonMapper mapper = mapperResolving(method("TOTP"));

        MismatchedInputException thrown = assertThrows(
                MismatchedInputException.class,
                () -> mapper.readValue("{\"method\":12,\"code\":\"123456\"}", TwoFactorRequest.class));

        assertSame(TwoFactorMethod.class, thrown.getTargetType(),
                "A method name that is not a string has to be reported against the method field.");
    }

    @Test
    public void aMissingMethodActuallyReachesTheNotNullValidation() {
        TwoFactorRequest request = mapperResolving(method("TOTP"))
                .readValue("{\"code\":\"123456\"}", TwoFactorRequest.class);

        assertNull(request.method(),
                "A missing method must not be invented, so the bean validation layer can reject it.");
    }
}
