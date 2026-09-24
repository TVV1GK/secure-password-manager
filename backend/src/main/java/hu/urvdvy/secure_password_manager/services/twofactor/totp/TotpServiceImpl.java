package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpEnrollmentResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.helpers.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class TotpServiceImpl implements TotpService {

    private final AccountRepository accountRepository;
    private final TwoFactorService twoFactorService;
    private final TotpCodeService totpCodeService;
    private final TotpSecretProtectorService totpSecretProtector;
    private final SessionResolver sessionResolver;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final LocalizationService ls;

    @Override
    @Transactional
    public TotpEnrollmentResponse beginEnrollment() {
        HttpSession session = sessionResolver.getSession();
        Account account = authenticatedAccountResolver.require();
        checkTotpIsNotEnabled(session, account);

        TotpEnrollment enrollment = totpCodeService.generateEnrollment(account.getEmail());
        session.setAttribute(
                PendingTotpEnrollment.SESSION_ATTRIBUTE,
                new PendingTotpEnrollment(totpSecretProtector.protect(account, enrollment.secret())));

        return new TotpEnrollmentResponse(
                enrollment.secret(),
                enrollment.provisioningUri(),
                TotpCodeService.DIGITS,
                TotpCodeService.TIME_STEP);
    }

    @Override
    @Transactional
    public TwoFactorRecoveryCodesResponse confirmEnrollment(String code) {
        HttpSession session = sessionResolver.getSession();
        Account account = authenticatedAccountResolver.require();
        checkTotpIsNotEnabled(session, account);

        Object pendingAttr = session.getAttribute(PendingTotpEnrollment.SESSION_ATTRIBUTE);
        if (!(pendingAttr instanceof PendingTotpEnrollment pending)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.enrollmentNotStarted"));
        }

        String secret = totpSecretProtector.reveal(account, pending.encryptedSecret());
        if (secret == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.code.mismatch"));
        }

        switch (totpCodeService.verify(account, secret, code)) {
            case MATCHED -> {
            }
            case REUSED -> throw new ApiException(
                    HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.code.alreadyUsed"));
            case MISMATCH -> throw new ApiException(
                    HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.code.mismatch"));
        }

        account.setEncryptedTotpSecret(pending.encryptedSecret());
        accountRepository.save(account);

        List<String> recoveryCodes = twoFactorService.syncRecoveryCodes(account, true);

        session.removeAttribute(PendingTotpEnrollment.SESSION_ATTRIBUTE);

        return recoveryCodes == null ? null : new TwoFactorRecoveryCodesResponse(recoveryCodes);
    }

    private void checkTotpIsNotEnabled(HttpSession session, Account account) {
        if (account.getEncryptedTotpSecret() != null) {
            session.removeAttribute(PendingTotpEnrollment.SESSION_ATTRIBUTE);
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.totp.alreadyEnabled"));
        }
    }
}
