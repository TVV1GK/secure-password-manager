package hu.urvdvy.secure_password_manager.services.twofactor;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.configurations.security.SessionResolver;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.TwoFactorAttemptException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import jakarta.servlet.http.HttpSession;

@Service
public class TwoFactorServiceImpl implements TwoFactorService {

    private final List<TwoFactorMethod> methods;
    private final Map<TwoFactorType, TwoFactorMethod> methodsByType;
    private final AccountRepository accountRepository;
    private final RecoveryCodeService recoveryCodeService;
    private final TwoFactorAttemptService twoFactorAttemptService;
    private final SessionResolver sessionResolver;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final LocalizationService ls;

    public TwoFactorServiceImpl(
            List<TwoFactorMethod> methods,
            AccountRepository accountRepository,
            RecoveryCodeService recoveryCodeService,
            TwoFactorAttemptService twoFactorAttemptService,
            SessionResolver sessionResolver,
            AuthenticatedAccountResolver authenticatedAccountResolver,
            LocalizationService ls) {
        this.methods = List.copyOf(methods);
        this.methodsByType = buildRegistry(this.methods);
        this.accountRepository = accountRepository;
        this.recoveryCodeService = recoveryCodeService;
        this.twoFactorAttemptService = twoFactorAttemptService;
        this.sessionResolver = sessionResolver;
        this.authenticatedAccountResolver = authenticatedAccountResolver;
        this.ls = ls;
    }

    @Override
    @Transactional
    public TwoFactorSettingsResponse currentSettings() {
        Account account = authenticatedAccountResolver.require();
        return settings(account);
    }

    @Override
    @Transactional
    public TwoFactorSettingsResponse settings(Account account) {
        List<TwoFactorType> enabledTypes = getEnabledTypes(account);

        return new TwoFactorSettingsResponse(
                enabledTypes.contains(TwoFactorType.TOTP),
                enabledTypes.contains(TwoFactorType.RECOVERY_CODE),
                recoveryCodeService.countRemaining(account));
    }

    @Override
    @Transactional
    public List<String> syncRecoveryCodes(Account account, boolean shouldTryRegenerate) {
        List<TwoFactorType> enabledTypes = getEnabledTypes(account);
        if ((enabledTypes.size() == 1 && enabledTypes.contains(TwoFactorType.RECOVERY_CODE))
                || enabledTypes.isEmpty()) {
            TwoFactorMethod method = methodsByType.get(TwoFactorType.RECOVERY_CODE);
            method.disable(account);
            enabledTypes = List.of();
        }

        return shouldTryRegenerate && !enabledTypes.isEmpty()
                ? recoveryCodeService.regenerate(account)
                : null;
    }

    @Override
    @Transactional
    public void verifyPendingLogin(TwoFactorType type, String code) {
        HttpSession session = sessionResolver.requireSession();

        Object pendingAttr = session.getAttribute(PendingTwoFactorAuthentication.SESSION_ATTRIBUTE);
        if (!(pendingAttr instanceof PendingTwoFactorAuthentication pending)) {
            authenticatedAccountResolver.require();
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.noPendingLogin"));
        }

        Account account = accountRepository.findById(pending.principal().id())
                .orElseThrow(() -> {
                    sessionResolver.close();
                    return new ApiException(
                            HttpStatus.UNAUTHORIZED, ls.t("error.accountNotFound"));
                });

        verifyCode(account, type, code);

        session.removeAttribute(PendingTwoFactorAuthentication.SESSION_ATTRIBUTE);
        sessionResolver.link(pending.principal());
    }

    @Override
    @Transactional
    public TwoFactorRecoveryCodesResponse regenerateRecoveryCodes() {
        Account account = authenticatedAccountResolver.require();
        checkTwoFactorEnabled(account);

        List<String> recoveryCodes = recoveryCodeService.regenerate(account);

        return new TwoFactorRecoveryCodesResponse(recoveryCodes);
    }

    @Override
    @Transactional
    public void disable(TwoFactorType type) {
        Account account = authenticatedAccountResolver.require();
        TwoFactorMethod method = methodFor(type);
        checkTwoFactorMethodEnabled(account, method);

        method.disable(account);
        syncRecoveryCodes(account, false);

        twoFactorAttemptService.reset(account, type);
        accountRepository.save(account);
    }

    private void checkTwoFactorEnabled(Account account) {
        if (!settings(account).anyEnabled()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.notEnabled"));
        }
    }

    private void checkTwoFactorMethodEnabled(Account account, TwoFactorMethod method) {
        if (!method.isEnabled(account)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, method.getDisabledMessage());
        }
    }

    private void verifyCode(Account account, TwoFactorType type, String code) {
        TwoFactorMethod method = methodFor(type);
        checkTwoFactorMethodEnabled(account, method);

        int triesLeft = twoFactorAttemptService.requireTriesLeft(account, type);

        switch (method.verify(account, code)) {
            case MATCHED -> twoFactorAttemptService.reset(account, type);
            case REUSED -> throw new TwoFactorAttemptException(
                    HttpStatus.BAD_REQUEST,
                    method.getCodeReusedMessage(),
                    triesLeft,
                    null);
            case MISMATCH -> {
                twoFactorAttemptService.registerFailure(account, type);
                throw new TwoFactorAttemptException(
                        HttpStatus.BAD_REQUEST,
                        method.getCodeMismatchMessage(),
                        triesLeft - 1,
                        null);
            }
        }
    }

    private TwoFactorMethod methodFor(TwoFactorType type) {
        TwoFactorMethod method = methodsByType.get(type);
        if (method == null) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"));
        }

        return method;
    }

    private List<TwoFactorType> getEnabledTypes(Account account) {
        return methods.stream()
                .filter(method -> method.isEnabled(account))
                .map(method -> method.type())
                .toList();
    }

    private static Map<TwoFactorType, TwoFactorMethod> buildRegistry(List<TwoFactorMethod> methods) {
        Map<TwoFactorType, TwoFactorMethod> registry = new EnumMap<>(TwoFactorType.class);
        for (TwoFactorMethod method : methods) {
            if (registry.put(method.type(), method) != null) {
                throw new IllegalStateException(
                        "More than one TwoFactorMethod implementation claims the type " + method.type() + ".");
            }
        }

        for (TwoFactorType type : TwoFactorType.values()) {
            if (!registry.containsKey(type)) {
                throw new IllegalStateException(
                        "No TwoFactorMethod implementation is registered for the type " + type + ".");
            }
        }

        return Map.copyOf(registry);
    }
}
