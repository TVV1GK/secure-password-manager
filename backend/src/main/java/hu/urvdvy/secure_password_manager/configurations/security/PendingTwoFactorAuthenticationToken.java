package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.Serial;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

public final class PendingTwoFactorAuthenticationToken extends RememberMeAuthenticationToken {

    @Serial
    private static final long serialVersionUID = 1L;

    public static final String AUTHORITY = "ROLE_TWO_FACTOR_PENDING";
    private static final String KEY = "spm.pending-two-factor";

    private final Instant expiresAt;

    public PendingTwoFactorAuthenticationToken(AccountPrincipal principal, Instant expiresAt) {
        super(
                KEY,
                Objects.requireNonNull(principal, "The principal of a pending login must be known."),
                List.of(new SimpleGrantedAuthority(AUTHORITY)));

        this.expiresAt = Objects.requireNonNull(expiresAt, "A pending login must carry the expiry of its login.");
    }

    public AccountPrincipal principal() {
        return (AccountPrincipal) getPrincipal();
    }

    public boolean hasExpired(Instant now) {
        return !now.isBefore(expiresAt);
    }
}
