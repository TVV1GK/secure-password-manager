package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public class ApiAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final LocalizationService ls;

    private final boolean exposeCause;

    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException ex) throws IOException {
        SecurityErrorResponder.respond(
                response, HttpStatus.UNAUTHORIZED, messageFor(ex.getAuthenticationRequest()),
                exposeCause ? ex : null);
    }

    private String messageFor(Authentication authentication) {
        if (authentication == null) {
            return ls.t("error.loginRequired");
        }

        return switch (authentication) {
            case PendingTwoFactorAuthenticationToken _ -> ls.t("error.twoFactor.authenticationRequired");
            default -> ls.t("error.loginRequired");
        };
    }
}
