package hu.urvdvy.secure_password_manager.configurations.security;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.servlet.FilterChain;
import tools.jackson.databind.ObjectMapper;

public class PendingTwoFactorAuthenticationFilterTest {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final String SECOND_FACTOR_ENDPOINT = "/api/v1/auth/login/2fa";
    private static final String TWO_FACTOR_SETTINGS_ENDPOINT = "/api/v1/auth/2fa";

    private LocalizationService ls;
    private FilterChain filterChain;

    @BeforeEach
    public void setUp() {
        ls = mock(LocalizationService.class);
        when(ls.t(anyString())).thenReturn("Two-factor verification is required before this resource can be accessed.");
        filterChain = mock(FilterChain.class);
    }

    @AfterEach
    public void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    private PendingTwoFactorAuthenticationFilter filter() {
        return new PendingTwoFactorAuthenticationFilter(ls);
    }

    private void authenticateAs(Authentication authentication) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);
    }

    private void authenticateAsPendingTwoFactor() {
        authenticateAs(new PreAuthenticatedAuthenticationToken(
                new AccountPrincipal(UUID.randomUUID(), "someone@example.com"),
                null,
                List.of(new SimpleGrantedAuthority(
                        PendingTwoFactorAuthenticationFilter.TWO_FACTOR_PENDING_AUTHORITY))));
    }

    private void authenticateAsFullyAuthenticated() {
        authenticateAs(new PreAuthenticatedAuthenticationToken(
                new AccountPrincipal(UUID.randomUUID(), "someone@example.com"),
                null,
                List.of(new SimpleGrantedAuthority("ROLE_USER"))));
    }

    private MockHttpServletRequest requestTo(String method, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setRequestURI(path);
        return request;
    }

    private MockHttpServletRequest requestTo(String path) {
        return requestTo("GET", path);
    }

    @Test
    public void blocksAVaultRequestFromASessionThatHasNotPassedTheSecondFactor() throws Exception {
        authenticateAsPendingTwoFactor();
        MockHttpServletRequest request = requestTo("/api/v1/vault/items");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter().doFilter(request, response, filterChain);

        assertEquals(HttpStatus.FORBIDDEN.value(), response.getStatus(),
                "A half authenticated session must be refused, not redirected, because the client is not a browser.");
        verify(filterChain, never()).doFilter(request, response);
    }

    @Test
    public void blocksEveryOtherPathIncludingTheSecondFactorEnrolmentEndpoints() throws Exception {
        authenticateAsPendingTwoFactor();

        String[] blockedPaths = {
                "/api/v1/vault",
                "/api/v1/auth/2fa/totp/enrollment",
                "/api/v1/auth/2fa/totp/enrollment/confirm",
                "/api/v1/test",
                "/actuator/health"
        };

        for (String path : blockedPaths) {
            MockHttpServletRequest request = requestTo("POST", path);
            MockHttpServletResponse response = new MockHttpServletResponse();

            // A fresh filter per path, mirroring the per request instance the chain creates.
            filter().doFilter(request, response, filterChain);

            assertEquals(HttpStatus.FORBIDDEN.value(), response.getStatus(),
                    path + " must not be reachable before the second factor is verified.");
            verify(filterChain, never()).doFilter(request, response);
        }
    }

    @Test
    public void blocksTheSecondFactorSettingsEndpointForEveryMethodThatChangesState() throws Exception {
        authenticateAsPendingTwoFactor();

        String[] blockedMethods = { "PATCH", "DELETE", "PUT", "POST" };

        for (String method : blockedMethods) {
            MockHttpServletRequest request = requestTo(method, TWO_FACTOR_SETTINGS_ENDPOINT);
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter().doFilter(request, response, filterChain);

            assertEquals(HttpStatus.FORBIDDEN.value(), response.getStatus(),
                    method + " " + TWO_FACTOR_SETTINGS_ENDPOINT
                            + " must not be reachable before the second factor is verified.");
            verify(filterChain, never()).doFilter(request, response);
        }
    }

    @Test
    public void allowsOnlyTheRequestsThatCanFinishTheSecondFactor() throws Exception {
        authenticateAsPendingTwoFactor();

        MockHttpServletRequest submit = requestTo("POST", SECOND_FACTOR_ENDPOINT);
        MockHttpServletResponse submitResponse = new MockHttpServletResponse();
        filter().doFilter(submit, submitResponse, filterChain);

        assertEquals(HttpStatus.OK.value(), submitResponse.getStatus(),
                "Submitting the second factor must stay reachable so the login can be completed.");
        verify(filterChain).doFilter(submit, submitResponse);

        MockHttpServletRequest settings = requestTo("GET", TWO_FACTOR_SETTINGS_ENDPOINT);
        MockHttpServletResponse settingsResponse = new MockHttpServletResponse();
        filter().doFilter(settings, settingsResponse, filterChain);

        assertEquals(HttpStatus.OK.value(), settingsResponse.getStatus(),
                "Reading which factors the account has must stay reachable so the client can render the challenge.");
        verify(filterChain).doFilter(settings, settingsResponse);
    }

    @Test
    public void allowsTheSecondFactorSubmissionOnlyWithItsOwnMethod() throws Exception {
        authenticateAsPendingTwoFactor();
        MockHttpServletRequest request = requestTo("GET", SECOND_FACTOR_ENDPOINT);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter().doFilter(request, response, filterChain);

        assertEquals(HttpStatus.FORBIDDEN.value(), response.getStatus(),
                "The submission path must not be reachable with any other method than the one it is mapped to.");
        verify(filterChain, never()).doFilter(request, response);
    }

    @Test
    public void theBlockedAnswerIsTheSameApiErrorBodyEveryOtherEndpointProduces() throws Exception {
        authenticateAsPendingTwoFactor();
        MockHttpServletRequest request = requestTo("/api/v1/vault/items");
        MockHttpServletResponse response = new MockHttpServletResponse();

        Instant before = Instant.now();
        filter().doFilter(request, response, filterChain);
        Instant after = Instant.now();

        assertTrue(response.getContentType().startsWith("application/json"),
                "The rejection must be JSON so a client does not have to parse HTML.");

        ApiExceptionResponse body = OBJECT_MAPPER.readValue(response.getContentAsString(), ApiExceptionResponse.class);

        assertEquals(HttpStatus.FORBIDDEN.value(), body.status(), "The status must match the response status.");
        assertFalse(body.timestamp().isBefore(before) || body.timestamp().isAfter(after),
                "The timestamp must be the instant the filter rejected the request.");
        assertEquals("Two-factor verification is required before this resource can be accessed.", body.error(),
                "The message must be the localized one for this locale.");
        assertNull(body.cause(), "A rejection must never leak a cause to the client.");
    }

    @Test
    void aFullyAuthenticatedSessionIsNeverBlocked() throws Exception {
        authenticateAsFullyAuthenticated();
        MockHttpServletRequest request = requestTo("/api/v1/vault/items");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter().doFilter(request, response, filterChain);

        assertEquals(HttpStatus.OK.value(), response.getStatus(),
                "A session that passed both factors must reach its resources.");
        verify(filterChain).doFilter(request, response);
    }

    @Test
    public void anAnonymousSessionIsLeftToTheAuthorizationRules() throws Exception {
        authenticateAs(new AnonymousAuthenticationToken(
                "anonymous", "anonymousUser", List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS"))));
        MockHttpServletRequest request = requestTo("/api/v1/vault/items");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter().doFilter(request, response, filterChain);

        assertEquals(HttpStatus.OK.value(), response.getStatus(),
                "Rejecting anonymous callers is the job of the authorization rules, not of this filter.");
        verify(filterChain).doFilter(request, response);
    }

    @Test
    public void aRequestWithoutASecurityContextIsLeftAlone() throws Exception {
        MockHttpServletRequest request = requestTo("/api/v1/vault/items");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter().doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
    }

    @Test
    public void aPendingSessionBehindAContextPathStillOnlyReachesTheVerificationEndpoint() throws Exception {
        authenticateAsPendingTwoFactor();

        MockHttpServletRequest blocked = new MockHttpServletRequest("GET", "/spm/api/v1/vault/items");
        blocked.setContextPath("/spm");
        blocked.setRequestURI("/spm/api/v1/vault/items");
        MockHttpServletResponse blockedResponse = new MockHttpServletResponse();

        filter().doFilter(blocked, blockedResponse, filterChain);

        assertEquals(HttpStatus.FORBIDDEN.value(), blockedResponse.getStatus(),
                "The allowed paths must be matched relative to the context path, not the raw URI.");
        verify(filterChain, never()).doFilter(blocked, blockedResponse);

        MockHttpServletRequest allowed = new MockHttpServletRequest("POST", "/spm/api/v1/auth/login/2fa");
        allowed.setContextPath("/spm");
        allowed.setRequestURI("/spm/api/v1/auth/login/2fa");
        MockHttpServletResponse allowedResponse = new MockHttpServletResponse();

        filter().doFilter(allowed, allowedResponse, filterChain);

        assertEquals(HttpStatus.OK.value(), allowedResponse.getStatus(),
                "The submission path must stay reachable behind a context path too.");
        verify(filterChain).doFilter(allowed, allowedResponse);
    }

    @Test
    public void aMessageWithQuotesOrBackslashesStillProducesWellFormedJson() throws Exception {
        String awkwardMessage = "A message with \"quotes\" and a \\ backslash.";
        when(ls.t(anyString())).thenReturn(awkwardMessage);
        authenticateAsPendingTwoFactor();
        MockHttpServletRequest request = requestTo("/api/v1/vault/items");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter().doFilter(request, response, filterChain);

        ApiExceptionResponse body = OBJECT_MAPPER.readValue(response.getContentAsString(), ApiExceptionResponse.class);

        assertEquals(awkwardMessage, body.error(),
                "Quotes and backslashes in a localized message must survive the round trip unchanged.");
    }
}
