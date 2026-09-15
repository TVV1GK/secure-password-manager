package hu.urvdvy.secure_password_manager.services.twofactor;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedSessionLinker;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorVerificationResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.TwoFactorAttemptException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

@Service
public class TwoFactorServiceImpl implements TwoFactorService {

    private final List<TwoFactorMethod> methods;
    private final Map<TwoFactorType, TwoFactorMethod> methodsByType;
    private final AccountRepository accountRepository;
    private final RecoveryCodeService recoveryCodeService;
    private final TwoFactorAttemptService twoFactorAttemptService;
    private final AuthenticatedSessionLinker authenticatedSessionLinker;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final LocalizationService ls;

    public TwoFactorServiceImpl(
            List<TwoFactorMethod> methods,
            AccountRepository accountRepository,
            RecoveryCodeService recoveryCodeService,
            TwoFactorAttemptService twoFactorAttemptService,
            AuthenticatedSessionLinker authenticatedSessionLinker,
            AuthenticatedAccountResolver authenticatedAccountResolver,
            LocalizationService ls) {
        this.methods = List.copyOf(methods);
        this.methodsByType = buildRegistry(this.methods);
        this.accountRepository = accountRepository;
        this.recoveryCodeService = recoveryCodeService;
        this.twoFactorAttemptService = twoFactorAttemptService;
        this.authenticatedSessionLinker = authenticatedSessionLinker;
        this.authenticatedAccountResolver = authenticatedAccountResolver;
        this.ls = ls;
    }

    @Override
    @Transactional(readOnly = true)
    public TwoFactorSettingsResponse settings(Account account) {
        Map<TwoFactorType, Boolean> enabled = new EnumMap<>(TwoFactorType.class);
        for (TwoFactorMethod method : methods) {
            enabled.put(method.type(), method.isEnabled(account));
        }

        if (enabled.size() == 1 && enabled.containsKey(TwoFactorType.RECOVERY_CODE)) {
            TwoFactorMethod method = methodsByType.get(TwoFactorType.RECOVERY_CODE);
            method.disable(account);
            enabled.put(TwoFactorType.RECOVERY_CODE, false);
        }

        return new TwoFactorSettingsResponse(
                enabled.getOrDefault(TwoFactorType.TOTP, false),
                enabled.getOrDefault(TwoFactorType.RECOVERY_CODE, false),
                recoveryCodeService.countRemaining(account));
    }

    @Override
    public List<String> syncTwoFactorState(Account account) {
        boolean beforeEnabled = account.isTwoFactorEnabled();
        account.setTwoFactorEnabled(settings(account).anyEnabled());
        return !beforeEnabled && account.isTwoFactorEnabled()
                ? recoveryCodeService.generate(account)
                : null;
    }

    @Override
    @Transactional
    public TwoFactorVerificationResponse verifyPendingLogin(
            String type,
            String code,
            HttpServletRequest request,
            HttpServletResponse response) {
        TwoFactorType twoFactorType = requireType(type);
        HttpSession session = request.getSession(false);
        PendingTwoFactorAuthentication pending = pendingLogin(session);

        if (session == null || pending == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.noPendingLogin"));
        }

        Account account = accountRepository.findById(pending.principal().id())
                .orElseThrow(() -> new ApiException(
                        HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.noPendingLogin")));

        verifyCode(account, twoFactorType, code);

        session.removeAttribute(PendingTwoFactorAuthentication.SESSION_ATTRIBUTE);
        authenticatedSessionLinker.link(pending.principal(), request, response);

        return new TwoFactorVerificationResponse(pending.serverEvidenceM2());
    }

    @Override
    @Transactional
    public TwoFactorRecoveryCodesResponse regenerateRecoveryCodes(String type, String code) {
        TwoFactorType twoFactorType = requireType(type);
        Account account = authenticatedAccountResolver.require();

        verifyCode(account, twoFactorType, code);

        List<String> recoveryCodes = recoveryCodeService.regenerate(account);

        return new TwoFactorRecoveryCodesResponse(recoveryCodes);
    }

    @Override
    @Transactional
    public void disableAll(String type, String code) {
        TwoFactorType twoFactorType = requireType(type);
        Account account = authenticatedAccountResolver.require();

        verifyCode(account, twoFactorType, code);

        for (TwoFactorMethod method : methods) {
            method.disable(account);
        }

        syncTwoFactorState(account);

        if (account.isTwoFactorEnabled()) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"));
        }
        
        accountRepository.save(account);
        twoFactorAttemptService.resetAll(account);
    }

    private void verifyCode(Account account, TwoFactorType type, String code) {
        TwoFactorMethod method = methodFor(type);

        if (!method.isEnabled(account)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.notEnabled"));
        }

        int triesLeft = twoFactorAttemptService.triesLeft(account, type);

        switch (method.verify(account, code)) {
            case MATCHED -> twoFactorAttemptService.reset(account, type);
            case REUSED -> throw new TwoFactorAttemptException(
                    HttpStatus.BAD_REQUEST,
                    ls.t("error.twoFactor.invalidCode"),
                    triesLeft,
                    null);
            case MISMATCH -> {
                twoFactorAttemptService.registerFailure(account, type);
                throw new TwoFactorAttemptException(
                        HttpStatus.BAD_REQUEST,
                        ls.t("error.twoFactor.invalidCode"),
                        triesLeft - 1,
                        null);
            }
        }
    }

    private TwoFactorMethod methodFor(TwoFactorType type) {
        TwoFactorMethod method = methodsByType.get(type);
        if (method == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.unknownType"));
        }

        return method;
    }

    private TwoFactorType requireType(String type) {
        TwoFactorType twoFactorType = TwoFactorType.fromValue(type);
        if (twoFactorType == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.unknownType"));
        }

        return twoFactorType;
    }

    private PendingTwoFactorAuthentication pendingLogin(HttpSession session) {
        return session == null
                ? null
                : (PendingTwoFactorAuthentication) session.getAttribute(
                        PendingTwoFactorAuthentication.SESSION_ATTRIBUTE);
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
