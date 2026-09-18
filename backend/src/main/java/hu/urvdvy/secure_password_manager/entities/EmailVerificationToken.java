package hu.urvdvy.secure_password_manager.entities;

import java.time.Instant;
import java.util.UUID;

import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;

@Entity
@Table(name = "email_verification_tokens")
@Getter
@Setter
@Builder
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@ToString
public class EmailVerificationToken {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    @Setter(AccessLevel.NONE)
    private UUID id;

    @Column(name = "email", nullable = false, length = 254)
    @EqualsAndHashCode.Include
    private String email;

    @Enumerated(EnumType.STRING)
    @Column(name = "purpose", nullable = false, length = 32)
    @EqualsAndHashCode.Include
    private EmailVerificationPurpose purpose;

    @Column(name = "token_hash", nullable = false, unique = true, length = 64)
    @EqualsAndHashCode.Include
    private String tokenHash;

    @Column(name = "session_id", nullable = false, length = 36)
    @EqualsAndHashCode.Include
    private String sessionId;

    @Column(name = "is_verified", nullable = false)
    @Builder.Default
    private boolean isVerified = false;

    @Column(name = "expires_at", nullable = false)
    @EqualsAndHashCode.Include
    private Instant expiresAt;
}
