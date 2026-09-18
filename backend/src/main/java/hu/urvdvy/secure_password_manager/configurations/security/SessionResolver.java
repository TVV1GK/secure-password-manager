package hu.urvdvy.secure_password_manager.configurations.security;

import java.util.Collection;
import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Component
@RequiredArgsConstructor
public class SessionResolver {

    private final SecurityContextRepository securityContextRepository;
    private final LocalizationService ls;

    public void link(AccountPrincipal principal, Collection<? extends GrantedAuthority> anAuthorities) {
        ServletRequestAttributes servletRequestAttributes = getServletRequestAttributes();
        HttpServletRequest request = servletRequestAttributes.getRequest();
        HttpServletResponse response = servletRequestAttributes.getResponse();

        AccountPrincipal copyPrincipal = new AccountPrincipal(principal.id(), principal.email());
        Authentication authentication = new PreAuthenticatedAuthenticationToken(copyPrincipal, null, anAuthorities);

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        request.changeSessionId();
        securityContextRepository.saveContext(context, request, response);
    }

    public void link(AccountPrincipal principal) {
        link(principal, List.of());
    }

    public void close() {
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

    public HttpSession requireSession(HttpStatus status, String message) {
        HttpServletRequest request = getRequest();
        HttpSession session = request.getSession(false);
        if (session == null) {
            throw new ApiException(status, message);
        }
        return session;
    }

    public HttpSession requireSession() {
        return requireSession(HttpStatus.BAD_REQUEST, ls.t("error.sessionNotFound"));
    }

    public HttpServletRequest getRequest() {
        ServletRequestAttributes servletRequestAttributes = getServletRequestAttributes();
        return servletRequestAttributes.getRequest();
    }

    public HttpServletResponse getResponse() {
        ServletRequestAttributes servletRequestAttributes = getServletRequestAttributes();
        return servletRequestAttributes.getResponse();
    }

    private ServletRequestAttributes getServletRequestAttributes() {
        RequestAttributes requestAttributes = RequestContextHolder.getRequestAttributes();
        if (requestAttributes instanceof ServletRequestAttributes servletRequestAttributes) {
            return servletRequestAttributes;
        }
        throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"));
    }
}
