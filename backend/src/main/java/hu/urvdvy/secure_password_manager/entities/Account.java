package hu.urvdvy.secure_password_manager.entities;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import jakarta.persistence.CascadeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.OneToMany;
import jakarta.persistence.Table;
import jakarta.persistence.Version;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;

@Entity
@Table(name = "accounts")
@Getter
@Setter
@Builder
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@ToString(onlyExplicitlyIncluded = true)
public class Account {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    @Setter(AccessLevel.NONE)
    @ToString.Include
    private UUID id;

    @Column(name = "email", nullable = false, unique = true, length = 254)
    @EqualsAndHashCode.Include
    @ToString.Include
    private String email;

    @Column(name = "srp_salt", nullable = false, length = 64)
    private String srpSalt;

    @Column(name = "srp_verifier", nullable = false, length = 512)
    private String srpVerifier;

    @Column(name = "two_factor_enabled", nullable = false)
    @Builder.Default
    private boolean twoFactorEnabled = false;

    @Column(name = "totp_secret", length = 64)
    @Builder.Default
    private String totpSecret = null;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    @Setter(AccessLevel.NONE)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    @Setter(AccessLevel.NONE)
    private Instant updatedAt;

    @Version
    @Column(name = "version", nullable = false)
    @Builder.Default
    private Long version = 1L;
    
    @OneToMany(cascade = CascadeType.ALL, mappedBy = TwoFactorFailedAttempt.Fields.account, fetch = FetchType.LAZY, orphanRemoval = true)
    private List<TwoFactorFailedAttempt> failedTwoFactorAttempts;

    @OneToMany(cascade = CascadeType.ALL, mappedBy = TwoFactorRecoveryCode.Fields.account, fetch = FetchType.LAZY, orphanRemoval = true)
    private List<TwoFactorRecoveryCode> recoveryCodes;
}
