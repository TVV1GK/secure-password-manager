package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;

import org.springframework.http.HttpStatus;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;

import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public class ApiAccessDeniedHandler implements AccessDeniedHandler {

    private final LocalizationService ls;

    private final boolean exposeCause;

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException ex) throws IOException {
        SecurityErrorResponder.respond(response, HttpStatus.FORBIDDEN, ls.t("error.endpoint.forbidden"),
                exposeCause ? ex : null);
    }
}
