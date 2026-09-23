package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;
import java.time.Instant;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public class PendingTwoFactorExpiryFilter extends OncePerRequestFilter {

    private final SessionResolver sessionResolver;

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if ((authentication instanceof PendingTwoFactorAuthenticationToken pending)
                && pending.hasExpired(Instant.now())) {
            sessionResolver.clear(request, response);
        }

        filterChain.doFilter(request, response);
    }
}
