package hu.urvdvy.secure_password_manager.configurations.security;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.helpers.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

@ExtendWith(MockitoExtension.class)
public class AuthenticatedAccountResolverTest {

    private static final UUID ACCOUNT_ID = UUID.randomUUID();
    private static final String EMAIL = "someone@example.com";
    private static final String LOGIN_REQUIRED = "Authentication is required to access this resource.";
    private static final String ACCOUNT_NOT_FOUND = "The account of this session no longer exists.";
    private static final String UNEXPECTED = "An unexpected error occurred.";

    @Mock
    private AccountRepository accountRepository;

    @Mock
    private LocalizationService ls;

    private SessionResolver sessionResolver;
    private AuthenticatedAccountResolver resolver;

    @BeforeEach
    public void setUp() {
        sessionResolver = new SessionResolver(new HttpSessionSecurityContextRepository(), ls);
        resolver = new AuthenticatedAccountResolver(accountRepository, sessionResolver, ls);
    }

    @AfterEach
    public void releaseTheThread() {
        SecurityContextHolder.clearContext();
        RequestContextHolder.resetRequestAttributes();
    }

    private void authenticateAs(Object principal) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new PreAuthenticatedAuthenticationToken(principal, null, List.of()));
        SecurityContextHolder.setContext(context);
    }

    private MockHttpServletRequest bindARequestWithASession() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/v1/auth/2fa");
        request.setSession(new MockHttpSession());
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request, new MockHttpServletResponse()));
        return request;
    }

    private ApiException requireFails() {
        return assertThrows(ApiException.class, resolver::require);
    }

    private void assertSessionWasClosed(MockHttpServletRequest request) {
        assertNull(request.getSession(false),
                "The session must be invalidated, not merely left without an authentication.");
    }

    @Test
    public void theAccountOfTheAuthenticatedPrincipalIsReturned() {
        bindARequestWithASession();
        authenticateAs(new AccountPrincipal(ACCOUNT_ID, EMAIL));
        Account account = Account.builder().id(ACCOUNT_ID).email(EMAIL).build();
        when(accountRepository.findById(ACCOUNT_ID)).thenReturn(Optional.of(account));

        assertSame(account, resolver.require(), "A resolvable session must still hand its account to the caller.");
    }

    @Test
    public void aSessionWhoseAccountNoLongerExistsIsRejectedAndClosed() {
        MockHttpServletRequest request = bindARequestWithASession();
        authenticateAs(new AccountPrincipal(ACCOUNT_ID, EMAIL));
        when(ls.t("error.accountNotFound")).thenReturn(ACCOUNT_NOT_FOUND);
        when(accountRepository.findById(ACCOUNT_ID)).thenReturn(Optional.empty());

        ApiException rejection = requireFails();

        assertEquals(HttpStatus.UNAUTHORIZED, rejection.getStatusCode(),
                "A session pointing at an account that no longer exists must be refused, not served.");
        assertEquals(ACCOUNT_NOT_FOUND, rejection.getReason(),
                "The rejection must name the account that is gone, which is why the session cannot be served.");
        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "The session that was refused must not keep an authentication the holder can still read.");
        assertSessionWasClosed(request);
    }

    @Test
    public void aSessionWithoutAResolvablePrincipalIsAlsoClosed() {
        MockHttpServletRequest request = bindARequestWithASession();
        authenticateAs("a principal that is not an AccountPrincipal");

        assertEquals(HttpStatus.UNAUTHORIZED, requireFails().getStatusCode(),
                "A principal this application did not create cannot be resolved to an account.");

        assertNull(SecurityContextHolder.getContext().getAuthentication(),
                "The malformed authentication must not survive the rejection.");
        assertSessionWasClosed(request);
    }

    @Test
    public void aRequestWithoutASecurityContextIsRejectedWithoutBlowingUp() {
        MockHttpServletRequest request = bindARequestWithASession();

        assertEquals(HttpStatus.UNAUTHORIZED, requireFails().getStatusCode(),
                "An unauthenticated call must be refused.");

        assertSessionWasClosed(request);
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void aCallOutsideARequestIsAnInternalError() {
        RequestContextHolder.resetRequestAttributes();
        authenticateAs(new AccountPrincipal(ACCOUNT_ID, EMAIL));
        when(accountRepository.findById(any(UUID.class))).thenReturn(Optional.empty());
        when(ls.t("error.unexpected")).thenReturn(UNEXPECTED);

        ApiException rejection = requireFails();

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, rejection.getStatusCode(),
                "Resolving an account needs the request that carries the session, so a call without one is a "
                        + "programming error instead of a refused login.");
        assertEquals(UNEXPECTED, rejection.getReason(),
                "The answer must be the generic internal error, not a hint about the missing request.");
    }

    @Test
    public void aMissingAccountAndAMalformedPrincipalAreBothRefusedAsUnauthorized() {
        when(ls.t("error.loginRequired")).thenReturn(LOGIN_REQUIRED);
        when(ls.t("error.accountNotFound")).thenReturn(ACCOUNT_NOT_FOUND);

        MockHttpServletRequest missingAccountRequest = bindARequestWithASession();
        authenticateAs(new AccountPrincipal(ACCOUNT_ID, EMAIL));
        when(accountRepository.findById(ACCOUNT_ID)).thenReturn(Optional.empty());

        ApiException missingAccount = requireFails();

        MockHttpServletRequest malformedPrincipalRequest = bindARequestWithASession();
        authenticateAs("a principal that is not an AccountPrincipal");

        ApiException malformedPrincipal = requireFails();

        assertEquals(missingAccount.getStatusCode(), malformedPrincipal.getStatusCode(),
                "Both refusals must answer the same status, so the answer cannot probe which account exists.");
        assertEquals(HttpStatus.UNAUTHORIZED, malformedPrincipal.getStatusCode(),
                "Both refusals have to be an unauthorized answer.");
        assertEquals(ACCOUNT_NOT_FOUND, missingAccount.getReason(),
                "A session whose account is gone must say that the account is gone.");
        assertEquals(LOGIN_REQUIRED, malformedPrincipal.getReason(),
                "A caller without a principal this application created must be asked to log in.");
        assertSessionWasClosed(missingAccountRequest);
        assertSessionWasClosed(malformedPrincipalRequest);
    }
}
