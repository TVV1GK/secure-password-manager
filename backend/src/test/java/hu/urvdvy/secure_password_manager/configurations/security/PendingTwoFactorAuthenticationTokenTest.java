package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.time.Instant;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;

class PendingTwoFactorAuthenticationTokenTest {

    private static final UUID ACCOUNT_ID = UUID.randomUUID();
    private static final String EMAIL = "someone@example.com";

    private final AuthenticationTrustResolverImpl trustResolver = new AuthenticationTrustResolverImpl();

    @Test
    void aPendingLoginIsAuthenticatedButNotFullyAuthenticated() {
        PendingTwoFactorAuthenticationToken token = pendingLoginExpiringAt(Instant.now().plusSeconds(60));

        assertFalse(trustResolver.isAnonymous(token),
                "A login that proved its password is not an anonymous caller.");
        assertFalse(trustResolver.isFullyAuthenticated(token),
                "A login still missing its second factor must not pass fullyAuthenticated().");
        assertTrue(trustResolver.isRememberMe(token),
                "The pending login has to be the remember-me style authentication that Spring Security "
                        + "compares authenticated() and fullyAuthenticated() with.");
    }

    @Test
    void aPendingLoginCarriesTheAuthorityThatOnlyItHas() {
        PendingTwoFactorAuthenticationToken token = pendingLoginExpiringAt(Instant.now().plusSeconds(60));

        assertEquals(1, token.getAuthorities().size(),
                "A pending login is told apart by exactly one authority.");
        assertEquals(PendingTwoFactorAuthenticationToken.AUTHORITY,
                token.getAuthorities().iterator().next().getAuthority(),
                "The authority has to be the one the security filter chain asks for.");
    }

    @Test
    void aPendingLoginExpiresAtTheInstantOfItsLogin() {
        Instant expiry = Instant.now().plusSeconds(60);
        PendingTwoFactorAuthenticationToken token = pendingLoginExpiringAt(expiry);

        assertFalse(token.hasExpired(expiry.minusNanos(1)),
                "One instant before its expiry the login is still waiting for its second factor.");
        assertTrue(token.hasExpired(expiry),
                "At the expiry of the login the waiting ends, so the pending login is gone.");
        assertTrue(token.hasExpired(expiry.plusNanos(1)),
                "After the expiry of the login the pending login stays gone.");
    }

    @Test
    void aPendingLoginSurvivesTheSessionItIsStoredIn() throws Exception {
        PendingTwoFactorAuthenticationToken token = pendingLoginExpiringAt(Instant.now().plusSeconds(60));

        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(bytes)) {
            out.writeObject(token);
        }

        PendingTwoFactorAuthenticationToken restored;
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(bytes.toByteArray()))) {
            restored = (PendingTwoFactorAuthenticationToken) in.readObject();
        }

        assertEquals(ACCOUNT_ID, restored.principal().id(),
                "The sessions of this application are stored in a database, so the token has to survive "
                        + "being written out and read back.");
        assertEquals(EMAIL, restored.principal().email(), "The principal has to survive the round trip.");
    }

    private PendingTwoFactorAuthenticationToken pendingLoginExpiringAt(Instant expiresAt) {
        return new PendingTwoFactorAuthenticationToken(new AccountPrincipal(ACCOUNT_ID, EMAIL), expiresAt);
    }
}
