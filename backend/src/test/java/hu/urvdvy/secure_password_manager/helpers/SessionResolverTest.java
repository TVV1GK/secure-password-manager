package hu.urvdvy.secure_password_manager.helpers;

import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

@ExtendWith(MockitoExtension.class)
public class SessionResolverTest {

    private static final AccountPrincipal PRINCIPAL = new AccountPrincipal(UUID.randomUUID(), "test@example.com");

    @Mock
    private SecurityContextRepository securityContextRepository;

    @Mock
    private LocalizationService ls;

    private SessionResolver sessionResolver;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeEach
    public void bindRequest() {
        lenient().when(ls.t(anyString())).thenAnswer(invocation -> invocation.getArgument(0));
        sessionResolver = new SessionResolver(securityContextRepository, ls);

        request = new MockHttpServletRequest();
        response = new MockHttpServletResponse();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request, response));
    }

    @AfterEach
    public void unbindRequest() {
        RequestContextHolder.resetRequestAttributes();
        SecurityContextHolder.clearContext();
    }

    @Test
    public void linkStoresTheAuthenticationAndRotatesTheSessionId() {
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        String oldSessionId = session.getId();
        Authentication authentication = new PreAuthenticatedAuthenticationToken(PRINCIPAL, null, List.of());

        sessionResolver.link(authentication);

        assertSame(authentication, SecurityContextHolder.getContext().getAuthentication());
        assertNotEquals(oldSessionId, request.getSession().getId(), "The session ID must change on login.");
        ArgumentCaptor<SecurityContext> context = ArgumentCaptor.forClass(SecurityContext.class);
        verify(securityContextRepository).saveContext(context.capture(), same(request), same(response));
        assertSame(authentication, context.getValue().getAuthentication());
    }

    @Test
    public void linkingAPrincipalAuthenticatesIt() {
        request.setSession(new MockHttpSession());

        sessionResolver.link(PRINCIPAL);

        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        assertInstanceOf(PreAuthenticatedAuthenticationToken.class, authentication);
        assertTrue(authentication.isAuthenticated());
        assertEquals(PRINCIPAL, authentication.getPrincipal());
        assertTrue(authentication.getAuthorities().isEmpty());
    }

    @Test
    public void logoutInvalidatesTheSessionAndClearsTheAuthentication() {
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        SecurityContextHolder.getContext().setAuthentication(
                new PreAuthenticatedAuthenticationToken(PRINCIPAL, null, List.of()));

        sessionResolver.logout();

        assertTrue(session.isInvalid());
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void logoutWorksWithoutASession() {
        sessionResolver.logout();

        assertNull(request.getSession(false));
    }

    @Test
    public void clearSavesAnEmptyContext() {
        SecurityContextHolder.getContext().setAuthentication(
                new PreAuthenticatedAuthenticationToken(PRINCIPAL, null, List.of()));

        sessionResolver.clear();

        assertNull(SecurityContextHolder.getContext().getAuthentication());
        ArgumentCaptor<SecurityContext> context = ArgumentCaptor.forClass(SecurityContext.class);
        verify(securityContextRepository).saveContext(context.capture(), same(request), same(response));
        assertNull(context.getValue().getAuthentication());
    }

    @Test
    public void clearUsesTheGivenRequestAndResponse() {
        MockHttpServletRequest otherRequest = new MockHttpServletRequest();
        MockHttpServletResponse otherResponse = new MockHttpServletResponse();

        sessionResolver.clear(otherRequest, otherResponse);

        assertNull(SecurityContextHolder.getContext().getAuthentication());
        ArgumentCaptor<SecurityContext> context = ArgumentCaptor.forClass(SecurityContext.class);
        verify(securityContextRepository).saveContext(context.capture(), same(otherRequest), same(otherResponse));
        assertNull(context.getValue().getAuthentication());
    }

    @Test
    public void getSessionCreatesASessionWhenThereIsNone() {
        assertNull(request.getSession(false));

        assertNotNull(sessionResolver.getSession());
        assertNotNull(request.getSession(false));
    }

    @Test
    public void getSessionReturnsTheExistingSession() {
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);

        assertSame(session, sessionResolver.getSession());
    }

    @Test
    public void exposesTheCurrentRequestAndResponse() {
        assertSame(request, sessionResolver.getRequest());
        assertSame(response, sessionResolver.getResponse());
    }

    @Test
    public void failsOutsideOfARequest() {
        RequestContextHolder.resetRequestAttributes();

        ApiException exception = assertThrows(ApiException.class, () -> sessionResolver.getRequest());

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, exception.getStatusCode());
        assertEquals("error.unexpected", exception.getReason());
    }
}
