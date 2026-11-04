package hu.urvdvy.secure_password_manager.services.twofactor;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.security.PendingTwoFactorAuthenticationToken;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.AttemptException;
import hu.urvdvy.secure_password_manager.helpers.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.login.SrpServerExchange;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptPolicy;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptService;
import hu.urvdvy.secure_password_manager.services.twofactor.attempt.TwoFactorAttemptState;
import hu.urvdvy.secure_password_manager.services.twofactor.email.EmailTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeTwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpTwoFactorMethod;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class TwoFactorServiceImpl implements TwoFactorService {

    private final TwoFactorMethodRegistry registry;
    private final AccountRepository accountRepository;
    private final RecoveryCodeService recoveryCodeService;
    private final TwoFactorAttemptService twoFactorAttemptService;
    private final EmailVerificationService emailVerificationService;
    private final SessionResolver sessionResolver;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final LocalizationService ls;

    @Override
    @Transactional
    public TwoFactorSettingsResponse currentSettings() {
        Account account = authenticatedAccountResolver.require();
        return settings(account);
    }

    @Override
    @Transactional
    public TwoFactorSettingsResponse settings(Account account) {
        List<TwoFactorMethod> enabledMethods = registry.enabledFor(account);

        return new TwoFactorSettingsResponse(
                enabledMethods.stream().anyMatch(method -> method instanceof TotpTwoFactorMethod),
                registry.all().stream().anyMatch(
                        method -> method instanceof EmailTwoFactorMethod && method.isEnrolled(account)),
                emailVerificationService.isEnabled(),
                enabledMethods.stream().anyMatch(method -> method instanceof RecoveryCodeTwoFactorMethod),
                recoveryCodeService.countRemaining(account));
    }

    @Override
    @Transactional
    public List<String> syncRecoveryCodes(Account account, boolean shouldTryRegenerate) {
        TwoFactorMethod recoveryCodes = registry.require(TwoFactorMethodRegistry.RECOVERY_CODE_METHOD_NAME);
        List<TwoFactorMethod> enabledMethods = registry.enabledFor(account);

        if (enabledMethods.size() == 1 && enabledMethods.contains(recoveryCodes)) {
            recoveryCodes.disable(account);
        } else if (shouldTryRegenerate && !enabledMethods.isEmpty() && !enabledMethods.contains(recoveryCodes)) {
            return recoveryCodeService.regenerate(account);
        }

        return null;
    }

    @Override
    @Transactional
    public void verifyPendingLogin(TwoFactorMethod method, String code) {
        HttpSession session = sessionResolver.getSession();
        PendingTwoFactorAuthenticationToken pending = requirePendingLogin();

        Account account = requirePendingAccount(pending);

        verifyCode(account, method, code);

        emailVerificationService.deleteAllBySessionId(session.getId());

        session.removeAttribute(SrpServerExchange.SESSION_ATTRIBUTE);

        sessionResolver.link(pending.principal());
    }

    @Override
    @Transactional
    public Object sendChallenge(TwoFactorMethod method) {
        Account account = requirePendingAccount(requirePendingLogin());
        checkTwoFactorMethodEnabled(account, method);

        if (!method.supportsChallenge()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.challengeNotSupported"));
        }

        return method.sendChallenge(account);
    }

    @Override
    @Transactional
    public TwoFactorRecoveryCodesResponse regenerateRecoveryCodes() {
        Account account = authenticatedAccountResolver.require();
        checkTwoFactorEnrolled(account);

        List<String> recoveryCodes = recoveryCodeService.regenerate(account);

        return new TwoFactorRecoveryCodesResponse(recoveryCodes);
    }

    @Override
    @Transactional
    public void disable(TwoFactorMethod method) {
        Account account = authenticatedAccountResolver.require();
        if (!method.canBeDisabled()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.cannotBeDisabled"));
        }
        if (!method.isEnrolled(account)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, method.getDisabledMessage());
        }

        method.disable(account);
        syncRecoveryCodes(account, false);

        twoFactorAttemptService.reset(account, method.getMethodName());
        accountRepository.save(account);
    }

    private PendingTwoFactorAuthenticationToken requirePendingLogin() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (!(authentication instanceof PendingTwoFactorAuthenticationToken pending)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.noPendingLogin"));
        }

        return pending;
    }

    private Account requirePendingAccount(PendingTwoFactorAuthenticationToken pending) {
        return accountRepository.findByIdAndEmail(pending.principal().id(), pending.principal().email())
                .orElseThrow(() -> {
                    HttpSession session = sessionResolver.getSession();
                    session.removeAttribute(SrpServerExchange.SESSION_ATTRIBUTE);
                    sessionResolver.clear();
                    return new ApiException(
                            HttpStatus.UNAUTHORIZED, ls.t("error.accountNotFound"));
                });
    }

    private void checkTwoFactorEnrolled(Account account) {
        if (!settings(account).anyEnrolled()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.notEnabled"));
        }
    }

    private void checkTwoFactorMethodEnabled(Account account, TwoFactorMethod method) {
        if (!method.isEnabled(account)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, method.getDisabledMessage());
        }
    }

    private void verifyCode(Account account, TwoFactorMethod method, String code) {
        checkTwoFactorMethodEnabled(account, method);

        String methodName = method.getMethodName();
        TwoFactorAttemptPolicy policy = method.getAttemptPolicy();
        if (policy == null) {
            switch (method.verify(account, code)) {
                case MATCHED -> {
                }
                case REUSED -> throw new AttemptException(
                        HttpStatus.BAD_REQUEST,
                        method.getCodeReusedMessage(),
                        null,
                        null);
                case MISMATCH -> throw new AttemptException(
                        HttpStatus.BAD_REQUEST,
                        method.getCodeMismatchMessage(),
                        null,
                        null);
            }
            return;
        }

        TwoFactorAttemptState attemptState = twoFactorAttemptService.getStateOf(account, methodName, policy);
        Duration remaining = attemptState.cooldownRemaining(policy, Instant.now());
        if (remaining != null) {
            throw new AttemptException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    ls.t("error.twoFactor.cooldown", remaining),
                    0,
                    remaining);
        }

        switch (method.verify(account, code)) {
            case MATCHED -> twoFactorAttemptService.reset(account, methodName);
            case REUSED -> throw new AttemptException(
                    HttpStatus.BAD_REQUEST,
                    method.getCodeReusedMessage(),
                    attemptState.triesLeft(policy),
                    null);
            case MISMATCH -> {
                TwoFactorAttemptState updatedState = twoFactorAttemptService.registerFailure(
                        account, methodName, policy);
                throw new AttemptException(
                        HttpStatus.BAD_REQUEST,
                        method.getCodeMismatchMessage(),
                        updatedState.triesLeft(policy),
                        updatedState.cooldownRemaining(policy, Instant.now()));
            }
        }
    }
}
