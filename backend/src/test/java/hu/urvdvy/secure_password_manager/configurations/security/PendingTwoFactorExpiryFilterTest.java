package hu.urvdvy.secure_password_manager.configurations.security;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.mockito.Mockito.mock;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

class PendingTwoFactorExpiryFilterTest {

    private static final UUID ACCOUNT_ID = UUID.randomUUID();
    private static final String EMAIL = "someone@example.com";

    private final HttpSessionSecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();
    private final LocalizationService ls = mock(LocalizationService.class);
    private final SessionResolver sessionResolver = new SessionResolver(securityContextRepository, ls);
    private final PendingTwoFactorExpiryFilter filter = new PendingTwoFactorExpiryFilter(sessionResolver);

    @AfterEach
    public void releaseTheThread() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void aLoginThatWaitedTooLongForItsSecondFactorIsDropped() throws Exception {
        MockHttpServletRequest request = aRequestOf(pendingLoginExpiringAt(Instant.now().minusSeconds(1)));
        MockFilterChain filterChain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), filterChain);

        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "An expired login must not stay readable in the security context of the request.");
        assertNull(request.getSession(false).getAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY),
                "An expired login must not survive in the session either, or the next request would read it back.");
        assertSame(request, filterChain.getRequest(),
                "The call still has to travel on, the authorization rules decide what an anonymous caller may reach.");
    }

    @Test
    void aLoginThatIsStillWaitingKeepsItsSecondFactor() throws Exception {
        Authentication pending = pendingLoginExpiringAt(Instant.now().plusSeconds(60));
        MockHttpServletRequest request = aRequestOf(pending);
        MockFilterChain filterChain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), filterChain);

        assertSame(pending, SecurityContextHolder.getContext().getAuthentication(),
                "A login that answered in time must keep the authentication it is waiting with.");
        assertNotNull(request.getSession(false).getAttribute(
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY),
                "A login that answered in time must stay in the session.");
        assertSame(request, filterChain.getRequest(), "The call continues whichever way it is decided.");
    }

    @Test
    void aCompletedLoginIsNeverTouched() throws Exception {
        Authentication loggedIn = new PreAuthenticatedAuthenticationToken(
                new AccountPrincipal(ACCOUNT_ID, EMAIL), null, List.of());
        MockHttpServletRequest request = aRequestOf(loggedIn);
        MockFilterChain filterChain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), filterChain);

        assertSame(loggedIn, SecurityContextHolder.getContext().getAuthentication(),
                "Only a login waiting for its second factor carries an expiry, a completed one must survive.");
        assertSame(request, filterChain.getRequest(), "The call continues whichever way it is decided.");
    }

    @Test
    void anAnonymousCallerIsLeftAlone() throws Exception {
        Authentication anonymous = new AnonymousAuthenticationToken(
                "anonymous", "anonymousUser", List.of(() -> "ROLE_ANONYMOUS"));
        MockHttpServletRequest request = aRequestOf(anonymous);
        MockFilterChain filterChain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), filterChain);

        assertSame(anonymous, SecurityContextHolder.getContext().getAuthentication(),
                "An anonymous caller has nothing that could expire.");
        assertSame(request, filterChain.getRequest(), "The call continues whichever way it is decided.");
    }

    @Test
    void aRequestWithoutASecurityContextIsLeftAlone() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/vault/items");
        request.setSession(new MockHttpSession());
        MockFilterChain filterChain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), filterChain);

        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "A request without an authentication has nothing to drop.");
        assertSame(request, filterChain.getRequest(), "The call continues whichever way it is decided.");
    }

    @Test
    void theCallerIsNeverAnsweredByThisFilter() throws Exception {
        MockHttpServletRequest request = aRequestOf(pendingLoginExpiringAt(Instant.now().minusSeconds(5)));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertEquals(200, response.getStatus(),
                "Dropping an expired login is a state change, answering the caller is not this filter's job.");
    }

    private Authentication pendingLoginExpiringAt(Instant expiresAt) {
        return new PendingTwoFactorAuthenticationToken(new AccountPrincipal(ACCOUNT_ID, EMAIL), expiresAt);
    }

    private MockHttpServletRequest aRequestOf(Authentication authentication) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        MockHttpSession session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, context);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/vault/items");
        request.setSession(session);

        return request;
    }
}
