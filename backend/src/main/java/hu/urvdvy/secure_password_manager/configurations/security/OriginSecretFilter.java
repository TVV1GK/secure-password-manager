package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.web.filter.OncePerRequestFilter;

import hu.urvdvy.secure_password_manager.configurations.properties.OriginProperties;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public class OriginSecretFilter extends OncePerRequestFilter {

    static final String HEALTH_PATH = "/actuator/health";
    static final String HEADER_NAME = "X-SPM-Origin-Secret";

    private final byte[] expectedSecret;

    private final LocalizationService ls;

    public OriginSecretFilter(OriginProperties properties, LocalizationService ls) {
        this.expectedSecret = properties.enabled()
                ? properties.secret().getBytes(StandardCharsets.UTF_8)
                : new byte[0];
        this.ls = ls;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return HttpMethod.GET.matches(request.getMethod()) && HEALTH_PATH.equals(request.getRequestURI());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String provided = request.getHeader(HEADER_NAME);

        if (provided == null
                || !MessageDigest.isEqual(expectedSecret, provided.getBytes(StandardCharsets.UTF_8))) {
            SecurityErrorResponder.respond(response, HttpStatus.NOT_FOUND, ls.t("error.unexpected"));
            return;
        }

        chain.doFilter(request, response);
    }
}
