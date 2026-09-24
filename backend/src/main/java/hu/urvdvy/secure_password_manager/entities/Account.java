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
@EqualsAndHashCode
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

    @Column(name = "encrypted_totp_secret", length = 128)
    @Builder.Default
    private String encryptedTotpSecret = null;

    @Column(name = "email_two_factor_enabled", nullable = false)
    @Builder.Default
    private boolean emailTwoFactorEnabled = false;

    @CreationTimestamp
    @Column(name = "created_at", updatable = false, nullable = false)
    @Setter(AccessLevel.NONE)
    private Instant createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at", nullable = false)
    @Setter(AccessLevel.NONE)
    private Instant updatedAt;

    @OneToMany(cascade = CascadeType.ALL, mappedBy = TwoFactorFailedAttempt.Fields.account, fetch = FetchType.LAZY, orphanRemoval = true)
    @EqualsAndHashCode.Exclude
    private List<TwoFactorFailedAttempt> failedTwoFactorAttempts;

    @OneToMany(cascade = CascadeType.ALL, mappedBy = TwoFactorRecoveryCode.Fields.account, fetch = FetchType.LAZY, orphanRemoval = true)
    @EqualsAndHashCode.Exclude
    private List<TwoFactorRecoveryCode> recoveryCodes;

    @OneToMany(cascade = CascadeType.ALL, mappedBy = TotpUsedTimeStep.Fields.account, fetch = FetchType.LAZY, orphanRemoval = true)
    @EqualsAndHashCode.Exclude
    private List<TotpUsedTimeStep> totpUsedTimeSteps;

    @OneToMany(cascade = CascadeType.ALL, mappedBy = VaultItem.Fields.account, fetch = FetchType.LAZY, orphanRemoval = true)
    @EqualsAndHashCode.Exclude
    private List<VaultItem> vaultItems;

    @OneToMany(cascade = CascadeType.ALL, mappedBy = VaultEvent.Fields.account, fetch = FetchType.LAZY, orphanRemoval = true)
    @EqualsAndHashCode.Exclude
    private List<VaultEvent> vaultEvents;
}
