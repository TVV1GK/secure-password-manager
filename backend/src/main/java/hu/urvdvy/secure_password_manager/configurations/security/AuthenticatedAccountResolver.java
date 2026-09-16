package hu.urvdvy.secure_password_manager.configurations.security;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class AuthenticatedAccountResolver {

    private final AccountRepository accountRepository;
    private final LocalizationService ls;

    public Account require() {
        SecurityContext context = SecurityContextHolder.getContext();
        Authentication authentication = context == null ? null : context.getAuthentication();
        Object principal = authentication == null ? null : authentication.getPrincipal();

        if (!(principal instanceof AccountPrincipal accountPrincipal)) {
            closeSession();
            throw new ApiException(HttpStatus.UNAUTHORIZED, ls.t("error.loginRequired"));
        }

        return accountRepository.findById(accountPrincipal.id())
                .orElseThrow(() -> {
                    closeSession();
                    return new ApiException(HttpStatus.UNAUTHORIZED, ls.t("error.loginRequired"));
                });
    }

    public HttpSession requireSession() {
        RequestAttributes requestAttributes = RequestContextHolder.getRequestAttributes();
        if (requestAttributes instanceof ServletRequestAttributes servletRequestAttributes) {
            HttpServletRequest request = servletRequestAttributes.getRequest();
            return request.getSession(false);
        }
        throw new ApiException(HttpStatus.UNAUTHORIZED, ls.t("error.loginRequired"));
    }

    public void closeSession() {
        LogoutHandler logoutHandler = new SecurityContextLogoutHandler();
        RequestAttributes requestAttributes = RequestContextHolder.getRequestAttributes();

        if (requestAttributes instanceof ServletRequestAttributes servletRequestAttributes) {
            HttpServletRequest request = servletRequestAttributes.getRequest();
            HttpServletResponse response = servletRequestAttributes.getResponse();
            logoutHandler.logout(request, response, null);
            return;
        }

        SecurityContextHolder.clearContext();
    }
}
