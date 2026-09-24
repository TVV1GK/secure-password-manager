package hu.urvdvy.secure_password_manager.services.twofactor.email;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.dtos.twofactor.EmailTwoFactorTokenResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.helpers.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationServiceImpl;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class EmailTwoFactorServiceImpl implements EmailTwoFactorService {

    private final AccountRepository accountRepository;
    private final TwoFactorService twoFactorService;
    private final EmailVerificationService emailVerificationService;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final SessionResolver sessionResolver;
    private final LocalizationService ls;

    @Override
    @Transactional
    public EmailTwoFactorTokenResponse beginEnrollment() {
        checkMailerServiceIsEnabled();

        Account account = authenticatedAccountResolver.require();
        checkEmailTwoFactorIsNotEnabled(account);

        EmailVerificationServiceImpl.IssuedToken issuedToken = emailVerificationService.issueToken(
                account.getEmail(), EmailVerificationPurpose.TWO_FACTOR_ENROLLMENT);

        return new EmailTwoFactorTokenResponse(issuedToken.rawToken());
    }

    @Override
    @Transactional
    public TwoFactorRecoveryCodesResponse confirmEnrollment() {
        checkMailerServiceIsEnabled();

        Account account = authenticatedAccountResolver.require();
        checkEmailTwoFactorIsNotEnabled(account);

        emailVerificationService.requireConsume(account.getEmail(), EmailVerificationPurpose.TWO_FACTOR_ENROLLMENT);

        account.setEmailTwoFactorEnabled(true);
        accountRepository.save(account);

        List<String> recoveryCodes = twoFactorService.syncRecoveryCodes(account, true);

        emailVerificationService.deleteAllBySessionIdAndPurpose(sessionResolver.getSession().getId(),
                EmailVerificationPurpose.TWO_FACTOR_ENROLLMENT);

        return recoveryCodes == null ? null : new TwoFactorRecoveryCodesResponse(recoveryCodes);
    }

    private void checkMailerServiceIsEnabled() {
        if (!emailVerificationService.isEnabled()) {
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, ls.t("error.emailVerification.serviceUnavailable"));
        }
    }

    private void checkEmailTwoFactorIsNotEnabled(Account account) {
        if (account.isEmailTwoFactorEnabled()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.email.alreadyEnabled"));
        }
    }
}
