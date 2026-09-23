package hu.urvdvy.secure_password_manager.helpers;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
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

import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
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

    public void link(Authentication authentication) {
        ServletRequestAttributes servletRequestAttributes = getServletRequestAttributes();
        HttpServletRequest request = servletRequestAttributes.getRequest();
        HttpServletResponse response = servletRequestAttributes.getResponse();

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        request.changeSessionId();
        securityContextRepository.saveContext(context, request, response);
    }

    public void link(AccountPrincipal principal) {
        link(new PreAuthenticatedAuthenticationToken(
                new AccountPrincipal(principal.id(), principal.email()), null, List.of()));
    }

    public void logout() {
        LogoutHandler logoutHandler = new SecurityContextLogoutHandler();
        ServletRequestAttributes servletRequestAttributes = getServletRequestAttributes();
        HttpServletRequest request = servletRequestAttributes.getRequest();
        HttpServletResponse response = servletRequestAttributes.getResponse();
        logoutHandler.logout(request, response, null);
    }

    public void clear(HttpServletRequest request, HttpServletResponse response) {
        SecurityContext emptyContext = SecurityContextHolder.createEmptyContext();
        SecurityContextHolder.setContext(emptyContext);
        securityContextRepository.saveContext(emptyContext, request, response);
    }

    public void clear() {
        ServletRequestAttributes servletRequestAttributes = getServletRequestAttributes();
        HttpServletRequest request = servletRequestAttributes.getRequest();
        HttpServletResponse response = servletRequestAttributes.getResponse();
        clear(request, response);
    }

    public HttpSession getSession() {
        return getRequest().getSession(true);
    }

    public HttpServletRequest getRequest() {
        return getServletRequestAttributes().getRequest();
    }

    public HttpServletResponse getResponse() {
        return getServletRequestAttributes().getResponse();
    }

    private ServletRequestAttributes getServletRequestAttributes() {
        RequestAttributes requestAttributes = RequestContextHolder.getRequestAttributes();
        if (requestAttributes instanceof ServletRequestAttributes servletRequestAttributes) {
            return servletRequestAttributes;
        }
        throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"));
    }
}
