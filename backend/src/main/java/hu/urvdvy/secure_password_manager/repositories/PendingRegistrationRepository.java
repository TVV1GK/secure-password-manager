package hu.urvdvy.secure_password_manager.repositories;

import hu.urvdvy.secure_password_manager.entities.PendingRegistration;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Repository
public interface PendingRegistrationRepository extends JpaRepository<PendingRegistration, UUID> {

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<PendingRegistration> findByTokenHash(String tokenHash);

    @Modifying
    @Query(value = """
    INSERT INTO pending_registrations (email, srp_salt, srp_verifier, token_hash, expires_at)
    VALUES (:email, :salt, :verifier, :tokenHash, :expiresAt)
    ON CONFLICT (email) DO UPDATE SET
        srp_salt = EXCLUDED.srp_salt,
        srp_verifier = EXCLUDED.srp_verifier,
        token_hash = EXCLUDED.token_hash,
        expires_at = EXCLUDED.expires_at,
        updated_at = now()
    """, nativeQuery = true)
    void upsertByEmail(
            @Param("email") String email,
            @Param("salt") String salt,
            @Param("verifier") String verifier,
            @Param("tokenHash") String tokenHash,
            @Param("expiresAt") Instant expiresAt
    );

    @Modifying
    @Query("DELETE FROM PendingRegistration p WHERE p.expiresAt < :now")
    void deleteAllByExpiresAtBefore(Instant now);
}
