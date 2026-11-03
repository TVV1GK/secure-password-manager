package hu.urvdvy.secure_password_manager.services.twofactor;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeTwoFactorMethod;

@Component
public class TwoFactorMethodRegistry {

    public static final String RECOVERY_CODE_METHOD_NAME = "RECOVERY_CODE";

    private final List<TwoFactorMethod> methods;
    private final Map<String, TwoFactorMethod> methodsByName;
    private final LocalizationService ls;

    public TwoFactorMethodRegistry(List<TwoFactorMethod> methods, LocalizationService ls) {
        if (methods.isEmpty() || (methods.size() == 1 && methods.get(0) instanceof RecoveryCodeTwoFactorMethod)) {
            this.methods = List.of();
            this.methodsByName = Map.of();
        } else {
            this.methods = List.copyOf(methods);
            this.methodsByName = buildRegistry(this.methods);
        }
        this.ls = ls;
    }

    public TwoFactorMethod require(String methodName) {
        Objects.requireNonNull(methodName, "The name of the two-factor authentication method must not be null.");
        String name = trimToNull(methodName.toUpperCase(Locale.ROOT));
        TwoFactorMethod method = name == null ? null : methodsByName.get(name);
        if (method == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.methodNotSupported"));
        }
        return method;
    }

    public List<TwoFactorMethod> all() {
        return methods;
    }

    public List<TwoFactorMethod> enabledFor(Account account) {
        return methods.stream().filter(method -> method.isEnabled(account)).toList();
    }

    public Set<String> names() {
        return methodsByName.keySet();
    }

    private static Map<String, TwoFactorMethod> buildRegistry(List<TwoFactorMethod> methods) {
        Map<String, TwoFactorMethod> registry = new LinkedHashMap<>();
        for (TwoFactorMethod method : methods) {
            String reportedName = trimToNull(method.getMethodName());
            if (reportedName == null) {
                throw new IllegalStateException(
                        method.getClass().getSimpleName()
                                + " does not name the two-factor authentication method it implements.");
            }

            String name = reportedName.toUpperCase(Locale.ROOT);
            if (registry.put(name, method) != null) {
                throw new IllegalStateException(
                        "More than one TwoFactorMethod implementation is called \"" + name + "\".");
            }
        }

        if (!registry.containsKey(RECOVERY_CODE_METHOD_NAME)) {
            throw new IllegalStateException(
                    "The two-factor authentication method named \""
                            + RECOVERY_CODE_METHOD_NAME + "\" must be implemented"
                            + " if other two-factor authentication methods are present.");
        }

        return Map.copyOf(registry);
    }
}
