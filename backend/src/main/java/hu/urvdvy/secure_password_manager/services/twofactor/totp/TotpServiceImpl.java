package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpEnrollmentResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class TotpServiceImpl implements TotpService {

    private final AccountRepository accountRepository;
    private final RecoveryCodeService recoveryCodeService;
    private final TwoFactorService twoFactorService;
    private final TotpCodeService totpCodeService;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final LocalizationService ls;

    @Override
    @Transactional(readOnly = true)
    public TotpEnrollmentResponse beginEnrollment(HttpServletRequest httpRequest) {
        Account account = authenticatedAccountResolver.require();

        if (account.getTotpSecret() != null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.alreadyEnabled"));
        }

        TotpEnrollment enrollment = totpCodeService.generateEnrollment(account.getEmail());
        httpRequest.getSession(true).setAttribute(
                PendingTotpEnrollment.SESSION_ATTRIBUTE, new PendingTotpEnrollment(enrollment.secret()));

        return new TotpEnrollmentResponse(
                enrollment.secret(),
                enrollment.provisioningUri(),
                TotpCodeService.DIGITS,
                TotpCodeService.TIME_STEP);
    }

    @Override
    @Transactional
    public TwoFactorRecoveryCodesResponse confirmEnrollment(String code, HttpServletRequest httpRequest) {
        Account account = authenticatedAccountResolver.require();

        if (account.getTotpSecret() != null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.alreadyEnabled"));
        }

        PendingTotpEnrollment pending = pendingEnrollment(httpRequest);
        if (pending == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.enrollmentNotStarted"));
        }

        if (!totpCodeService.verify(pending.secret(), code)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.invalidCode"));
        }

        account.setTotpSecret(pending.secret());
        List<String> recoveryCodes = recoveryCodeService.generate(account);

        boolean enabledBefore = account.isTwoFactorEnabled();
        twoFactorService.syncEnabledState(account);

        if (!account.isTwoFactorEnabled()) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"));
        }
        if (!enabledBefore) {
            accountRepository.save(account);
        }

        httpRequest.getSession(false).removeAttribute(PendingTotpEnrollment.SESSION_ATTRIBUTE);

        return recoveryCodes == null ? null : new TwoFactorRecoveryCodesResponse(recoveryCodes);
    }

    private PendingTotpEnrollment pendingEnrollment(HttpServletRequest httpRequest) {
        HttpSession session = httpRequest.getSession(false);
        return session == null
                ? null
                : (PendingTotpEnrollment) session.getAttribute(PendingTotpEnrollment.SESSION_ATTRIBUTE);
    }
}
