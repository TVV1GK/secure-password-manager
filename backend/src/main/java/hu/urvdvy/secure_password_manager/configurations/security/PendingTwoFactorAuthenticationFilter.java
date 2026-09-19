package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import tools.jackson.databind.ObjectMapper;

@RequiredArgsConstructor
public class PendingTwoFactorAuthenticationFilter extends OncePerRequestFilter {

    public static final String TWO_FACTOR_PENDING_AUTHORITY = "ROLE_TWO_FACTOR_PENDING";
    private static final Map<String, Set<String>> ALLOWED_PATHS = Map.of(
            "/api/v1/auth/login/2fa", Set.of("POST"),
            "/api/v1/auth/2fa", Set.of("GET"));
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    private final LocalizationService ls;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        if (isPendingTwoFactorAuthentication() && !isSecondFactorEndpoint(request)) {
            reject(response);
            return;
        }

        filterChain.doFilter(request, response);
    }

    private boolean isPendingTwoFactorAuthentication() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null) {
            return false;
        }

        return authentication.getAuthorities().stream()
                .anyMatch(authority -> TWO_FACTOR_PENDING_AUTHORITY.equals(authority.getAuthority()));
    }

    private boolean isSecondFactorEndpoint(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        String method = request.getMethod();
        return ALLOWED_PATHS.getOrDefault(path, Set.of()).contains(method);
    }

    private void reject(HttpServletResponse response) throws IOException {
        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(errorBody());
    }

    private String errorBody() {
        ApiExceptionResponse body = new ApiExceptionResponse(
                Instant.now(),
                HttpStatus.FORBIDDEN.value(),
                ls.t("error.twoFactor.authenticationRequired"),
                null);

        return OBJECT_MAPPER.writeValueAsString(body);
    }
}
