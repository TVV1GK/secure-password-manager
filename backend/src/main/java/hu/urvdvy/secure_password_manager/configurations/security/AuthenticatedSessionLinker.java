package hu.urvdvy.secure_password_manager.configurations.security;

import java.util.Collection;
import java.util.List;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class AuthenticatedSessionLinker {

    private final SecurityContextRepository securityContextRepository;

    public void link(
            AccountPrincipal principal,
            HttpServletRequest request,
            HttpServletResponse response,
            Collection<? extends GrantedAuthority> anAuthorities) {
        AccountPrincipal copyPrincipal = new AccountPrincipal(principal.id(), principal.email());
        Authentication authentication = new PreAuthenticatedAuthenticationToken(copyPrincipal, null, anAuthorities);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        request.changeSessionId();
        securityContextRepository.saveContext(context, request, response);
    }

    public void link(
            AccountPrincipal principal,
            HttpServletRequest request,
            HttpServletResponse response) {
        link(principal, request, response, List.of());
    }
}
