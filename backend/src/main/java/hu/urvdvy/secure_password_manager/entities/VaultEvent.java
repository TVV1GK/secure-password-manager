package hu.urvdvy.secure_password_manager.entities;

import java.io.Serializable;
import java.util.UUID;

import hu.urvdvy.secure_password_manager.services.vault.VaultEventAction;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import lombok.experimental.FieldNameConstants;

@Entity
@Table(name = "vault_events")
@IdClass(VaultEvent.VaultEventId.class)
@Getter
@Setter
@Builder
@FieldNameConstants
@NoArgsConstructor(access = AccessLevel.PROTECTED)
@AllArgsConstructor(access = AccessLevel.PRIVATE)
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@ToString
public class VaultEvent {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    @Setter(AccessLevel.NONE)
    private UUID id;

    @Id
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "account_id", updatable = false, nullable = false)
    @EqualsAndHashCode.Include
    private Account account;

    @Column(name = "vault_item_id", updatable = false, nullable = false)
    private UUID vaultItemId;

    @Enumerated(EnumType.STRING)
    @Column(name = "action", updatable = false, nullable = false, length = 32)
    private VaultEventAction action;

    @Column(name = "version", updatable = false, nullable = false)
    @EqualsAndHashCode.Include
    private long version;

    public record VaultEventId(UUID id, UUID account) implements Serializable {
    }
}
