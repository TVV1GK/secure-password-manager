package hu.urvdvy.secure_password_manager.services.twofactor.attempt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;

import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptPolicy;
import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptProperties.Attempts;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorAttemptResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorFailedAttempt;
import hu.urvdvy.secure_password_manager.exceptions.TwoFactorAttemptException;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorFailedAttemptRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptServiceImpl;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorType;

@ExtendWith(MockitoExtension.class)
public class TwoFactorAttemptServiceImplTest {

    private static final UUID ACCOUNT_ID = UUID.randomUUID();
    private static final TwoFactorAttemptProperties POLICIES = new TwoFactorAttemptProperties(
            new Attempts(new TwoFactorAttemptPolicy(Duration.ofSeconds(30), 5)),
            new Attempts(new TwoFactorAttemptPolicy(Duration.ofMinutes(10), 5)),
            Duration.ofDays(1));

    @Mock
    private TwoFactorFailedAttemptRepository twoFactorAttemptRepository;

    @Mock
    private LocalizationService ls;

    private record StoredFailure(TwoFactorFailedAttempt attempt, Instant createdAt) {
    }
    private final List<StoredFailure> rows = new ArrayList<>();

    private static void stampCreatedAt(TwoFactorFailedAttempt attempt, Instant createdAt) {
        try {
            Field field = TwoFactorFailedAttempt.class.getDeclaredField("createdAt");
            field.setAccessible(true);
            field.set(attempt, createdAt);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(
                    "The createdAt field of TwoFactorFailedAttempt has to stay reachable for this test.", e);
        }
    }

    private Account account;
    private TwoFactorAttemptServiceImpl service;

    @BeforeEach
    public void setUp() {
        account = Account.builder().id(ACCOUNT_ID).email("someone@example.com").build();
        service = new TwoFactorAttemptServiceImpl(twoFactorAttemptRepository, POLICIES, ls);

        lenient().when(ls.t(anyString())).thenReturn("Too many failed attempts.");
        lenient().doReturn("Too many failed attempts.").when(ls).t(anyString(), any());
        lenient().when(twoFactorAttemptRepository.findAllByAccountAndTypeAndCreatedAtAfterOrderByCreatedAtAsc(
                any(), any(), any())).thenAnswer(invocation -> {
                    Account queriedAccount = invocation.getArgument(0);
                    TwoFactorType type = invocation.getArgument(1);
                    Instant createdAtAfter = invocation.getArgument(2);

                    return rows.stream()
                            .filter(row -> row.attempt().getAccount().equals(queriedAccount))
                            .filter(row -> row.attempt().getType() == type)
                            .filter(row -> row.createdAt().isAfter(createdAtAfter))
                            .sorted((first, second) -> first.createdAt().compareTo(second.createdAt()))
                            .map(row -> row.attempt())
                            .toList();
                });
        lenient().when(twoFactorAttemptRepository.save(any())).thenAnswer(invocation -> {
            TwoFactorFailedAttempt attempt = invocation.getArgument(0);
            Instant createdAt = Instant.now();
            stampCreatedAt(attempt, createdAt);
            rows.add(new StoredFailure(attempt, createdAt));
            return attempt;
        });
        lenient().doAnswer(invocation -> {
            Account deletedAccount = invocation.getArgument(0);
            TwoFactorType deletedType = invocation.getArgument(1);
            rows.removeIf(row -> row.attempt().getAccount().equals(deletedAccount)
                    && row.attempt().getType() == deletedType);
            return null;
        }).when(twoFactorAttemptRepository).deleteAllByAccountAndType(any(), any());
        lenient().doAnswer(invocation -> {
            Account deletedAccount = invocation.getArgument(0);
            rows.removeIf(row -> row.attempt().getAccount().equals(deletedAccount));
            return null;
        }).when(twoFactorAttemptRepository).deleteAllByAccount(any());
    }

    private void registerAllowedFailures(TwoFactorType type) {
        for (int failure = 0; failure < 4; failure++) {
            service.registerFailure(account, type);
        }
    }

    private TwoFactorAttemptException exhaustTheAllowance(TwoFactorType type) {
        return assertThrows(
                TwoFactorAttemptException.class,
                () -> service.registerFailure(account, type),
                "The wrong code that exhausts the allowance must be refused instead of counted away quietly.");
    }

    @Test
    public void anAccountThatNeverFailedHasEveryTryLeft() {
        assertEquals(5, service.requireTriesLeft(account, TwoFactorType.TOTP),
                "An account without recorded failures must get its full allowance.");
    }

    @Test
    public void everyWrongCodeCostsOneTry() {
        service.registerFailure(account, TwoFactorType.TOTP);
        assertEquals(4, service.requireTriesLeft(account, TwoFactorType.TOTP), "The first wrong code leaves four tries.");

        service.registerFailure(account, TwoFactorType.TOTP);
        assertEquals(3, service.requireTriesLeft(account, TwoFactorType.TOTP), "The second wrong code leaves three tries.");

        service.registerFailure(account, TwoFactorType.TOTP);
        assertEquals(2, service.requireTriesLeft(account, TwoFactorType.TOTP), "The third wrong code leaves two tries.");

        service.registerFailure(account, TwoFactorType.TOTP);
        assertEquals(1, service.requireTriesLeft(account, TwoFactorType.TOTP), "The fourth wrong code leaves one try.");
    }

    @Test
    public void theLastWrongCodeIsCountedAndStartsTheCooldownOfThatType() {
        registerAllowedFailures(TwoFactorType.TOTP);
        assertEquals(4, rows.size(), "Four wrong codes must be four recorded failures.");

        TwoFactorAttemptException thrown = exhaustTheAllowance(TwoFactorType.TOTP);

        assertEquals(5, rows.size(), "The last wrong code must be counted before the lock is applied.");
        assertEquals(HttpStatus.TOO_MANY_REQUESTS, thrown.getStatusCode(),
                "An exhausted allowance must answer that the client has to wait.");
        assertEquals(0, responseBody(thrown).triesLeft(), "Nothing is left after the last try was used.");

        long cooldown = responseBody(thrown).retryAfterMilliseconds();
        assertTrue(cooldown > 0 && cooldown <= Duration.ofSeconds(30).toMillis(),
                "The lock must last the window the first failure was recorded in, which is thirty seconds here but was "
                        + cooldown + "ms.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void aLockedTypeIsRejectedBeforeACodeIsEvenChecked() {
        registerAllowedFailures(TwoFactorType.TOTP);
        exhaustTheAllowance(TwoFactorType.TOTP);

        TwoFactorAttemptException thrown = assertThrows(
                TwoFactorAttemptException.class,
                () -> service.requireTriesLeft(account, TwoFactorType.TOTP),
                "A locked type must be rejected before a code is even submitted.");

        assertEquals(HttpStatus.TOO_MANY_REQUESTS, thrown.getStatusCode(),
                "A locked type must answer that the client has to wait.");
        assertEquals(0, responseBody(thrown).triesLeft(), "A locked type has no tries to offer.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void burningOneTypeDoesNotLockTheOthers() {
        registerAllowedFailures(TwoFactorType.TOTP);
        exhaustTheAllowance(TwoFactorType.TOTP);

        assertEquals(5, service.requireTriesLeft(account, TwoFactorType.RECOVERY_CODE),
                "Exhausting TOTP must not take recovery codes away.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void burningOneTypeDoesNotCloseAnotherAccountsAllowance() {
        registerAllowedFailures(TwoFactorType.TOTP);
        exhaustTheAllowance(TwoFactorType.TOTP);

        Account otherAccount = Account.builder().id(UUID.randomUUID()).email("someone-else@example.com").build();

        assertEquals(5, service.requireTriesLeft(otherAccount, TwoFactorType.TOTP),
                "The attempt counter lives on the account, so another account must keep its full allowance.");
    }

    @Test
    public void aCorrectCodeClearsTheCounterOfItsOwnType() {
        service.registerFailure(account, TwoFactorType.TOTP);
        service.registerFailure(account, TwoFactorType.RECOVERY_CODE);

        service.reset(account, TwoFactorType.TOTP);

        assertEquals(5, service.requireTriesLeft(account, TwoFactorType.TOTP), "A correct code must clear the counter.");
        assertEquals(4, service.requireTriesLeft(account, TwoFactorType.RECOVERY_CODE),
                "Clearing one type must leave the other type's counter alone.");
    }

    @Test
    public void disablingTheSecondFactorsClearsEveryCounter() {
        service.registerFailure(account, TwoFactorType.TOTP);
        service.registerFailure(account, TwoFactorType.RECOVERY_CODE);

        service.resetAll(account);

        assertEquals(5, service.requireTriesLeft(account, TwoFactorType.TOTP), "Every type must start over.");
        assertEquals(5, service.requireTriesLeft(account, TwoFactorType.RECOVERY_CODE), "Every type must start over.");
    }

    @Test
    public void aFailureThatAgedOutOfTheWindowStopsCounting() {
        service.registerFailure(account, TwoFactorType.TOTP);
        when(twoFactorAttemptRepository.findAllByAccountAndTypeAndCreatedAtAfterOrderByCreatedAtAsc(
                any(), any(), any())).thenReturn(List.of());

        assertEquals(5, service.requireTriesLeft(account, TwoFactorType.TOTP),
                "A failure that slid out of the window must hand its try back.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void everyTypeDrawsItsWindowFromItsOwnPolicy() {
        registerAllowedFailures(TwoFactorType.RECOVERY_CODE);
        exhaustTheAllowance(TwoFactorType.RECOVERY_CODE);

        TwoFactorAttemptException thrown = assertThrows(
                TwoFactorAttemptException.class,
                () -> service.requireTriesLeft(account, TwoFactorType.RECOVERY_CODE),
                "Five wrong recovery codes inside ten minutes must lock that type.");

        long cooldown = responseBody(thrown).retryAfterMilliseconds();
        assertTrue(cooldown > Duration.ofSeconds(30).toMillis() && cooldown <= Duration.ofMinutes(10).toMillis(),
                "Recovery codes draw their window from spm.2fa.recovery.attempts, which is ten minutes here and must "
                        + "not be the thirty second TOTP window, but was " + cooldown + "ms.");
    }

    private static TwoFactorAttemptResponse responseBody(TwoFactorAttemptException thrown) {
        return (TwoFactorAttemptResponse) thrown.toResponseBody(Instant.now(), null);
    }
}
