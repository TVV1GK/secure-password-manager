package hu.urvdvy.secure_password_manager.helpers;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;

import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.configurations.security.PendingTwoFactorAuthenticationToken;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

@ExtendWith(MockitoExtension.class)
public class AuthenticatedAccountResolverTest {

    private static final AccountPrincipal PRINCIPAL = new AccountPrincipal(UUID.randomUUID(), "test@example.com");

    @Mock
    private AccountRepository accountRepository;

    @Mock
    private SessionResolver sessionResolver;

    @Mock
    private LocalizationService ls;

    @InjectMocks
    private AuthenticatedAccountResolver resolver;

    @BeforeEach
    public void translateToTheMessageCode() {
        lenient().when(ls.t(anyString())).thenAnswer(invocation -> invocation.getArgument(0));
    }

    @AfterEach
    public void clearSecurityContext() {
        SecurityContextHolder.clearContext();
    }

    private static void authenticate(Object principal) {
        SecurityContextHolder.getContext().setAuthentication(
                new PreAuthenticatedAuthenticationToken(principal, null, List.of()));
    }

    @Test
    public void returnsTheAccountOfTheLoggedInPrincipal() {
        Account account = mock(Account.class);
        authenticate(PRINCIPAL);
        when(accountRepository.findByIdAndEmail(PRINCIPAL.id(), PRINCIPAL.email())).thenReturn(Optional.of(account));

        assertSame(account, resolver.require());
        verify(sessionResolver, never()).logout();
    }

    @Test
    public void returnsTheAccountOfAPendingLogin() {
        Account account = mock(Account.class);
        SecurityContextHolder.getContext().setAuthentication(
                new PendingTwoFactorAuthenticationToken(PRINCIPAL, Instant.now().plusSeconds(60)));
        when(accountRepository.findByIdAndEmail(PRINCIPAL.id(), PRINCIPAL.email())).thenReturn(Optional.of(account));

        assertSame(account, resolver.require());
    }

    @Test
    public void rejectsAMissingAuthentication() {
        ApiException exception = assertThrows(ApiException.class, () -> resolver.require());

        assertEquals(HttpStatus.UNAUTHORIZED, exception.getStatusCode());
        assertEquals("error.loginRequired", exception.getReason());
        verify(sessionResolver).logout();
        verifyNoInteractions(accountRepository);
    }

    @Test
    public void rejectsAnAnonymousAuthentication() {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken(
                "key", "anonymousUser", List.of(new SimpleGrantedAuthority("ROLE_ANONYMOUS"))));

        ApiException exception = assertThrows(ApiException.class, () -> resolver.require());

        assertEquals(HttpStatus.UNAUTHORIZED, exception.getStatusCode());
        assertEquals("error.loginRequired", exception.getReason());
        verify(sessionResolver).logout();
        verifyNoInteractions(accountRepository);
    }

    @Test
    public void rejectsAPrincipalThatIsNotAnAccount() {
        authenticate("user");

        ApiException exception = assertThrows(ApiException.class, () -> resolver.require());

        assertEquals(HttpStatus.UNAUTHORIZED, exception.getStatusCode());
        verify(sessionResolver).logout();
    }

    @Test
    public void logsOutWhenTheAccountNoLongerExists() {
        authenticate(PRINCIPAL);
        when(accountRepository.findByIdAndEmail(PRINCIPAL.id(), PRINCIPAL.email())).thenReturn(Optional.empty());

        ApiException exception = assertThrows(ApiException.class, () -> resolver.require());

        assertEquals(HttpStatus.UNAUTHORIZED, exception.getStatusCode());
        assertEquals("error.accountNotFound", exception.getReason());
        verify(sessionResolver).logout();
    }
}
