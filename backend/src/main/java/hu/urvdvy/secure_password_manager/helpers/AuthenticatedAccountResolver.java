package hu.urvdvy.secure_password_manager.helpers;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class AuthenticatedAccountResolver {

    private final AccountRepository accountRepository;
    private final SessionResolver sessionResolver;
    private final LocalizationService ls;

    @Transactional
    public Account require() {
        SecurityContext context = SecurityContextHolder.getContext();
        Authentication authentication = context == null ? null : context.getAuthentication();
        Object principal = authentication == null ? null : authentication.getPrincipal();

        if (!(principal instanceof AccountPrincipal accountPrincipal)) {
            sessionResolver.logout();
            throw new ApiException(HttpStatus.UNAUTHORIZED, ls.t("error.loginRequired"));
        }

        return accountRepository.findByIdAndEmail(accountPrincipal.id(), accountPrincipal.email())
                .orElseThrow(() -> {
                    sessionResolver.logout();
                    return new ApiException(HttpStatus.UNAUTHORIZED, ls.t("error.accountNotFound"));
                });
    }
}
