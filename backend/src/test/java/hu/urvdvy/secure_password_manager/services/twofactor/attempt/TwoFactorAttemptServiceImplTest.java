package hu.urvdvy.secure_password_manager.services.twofactor.attempt;

import java.lang.reflect.Field;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import org.mockito.Mock;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.mockito.junit.jupiter.MockitoExtension;

import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorProperties;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorFailedAttempt;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorFailedAttemptRepository;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptPolicy;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptServiceImpl;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptState;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethod;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorMethodRegistry;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;

/**
 * The attempt service only records and reads failures. Rejecting a locked method
 * is done by {@code TwoFactorServiceImpl} out of the state this service hands
 * back, so the assertions here are about the state and the rows behind it.
 */
@ExtendWith(MockitoExtension.class)
public class TwoFactorAttemptServiceImplTest {

    private static final UUID ACCOUNT_ID = UUID.randomUUID();
    private static final String TOTP = "TOTP";
    private static final String RECOVERY_CODE = "RECOVERY_CODE";
    private static final TwoFactorAttemptPolicy TOTP_POLICY =
            new TwoFactorAttemptPolicy(Duration.ofSeconds(30), 5);
    private static final TwoFactorAttemptPolicy RECOVERY_CODE_POLICY =
            new TwoFactorAttemptPolicy(Duration.ofMinutes(10), 5);
    private static final TwoFactorProperties PROPERTIES = new TwoFactorProperties(Duration.ofDays(1));

    @Mock
    private TwoFactorFailedAttemptRepository twoFactorAttemptRepository;

    @Mock
    private TwoFactorMethodRegistry twoFactorMethodRegistry;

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

    private static TwoFactorMethod method(String name, TwoFactorAttemptPolicy policy) {
        return new TwoFactorMethod() {
            @Override
            public String getMethodName() {
                return name;
            }

            @Override
            public boolean isEnabled(Account account) {
                return true;
            }

            @Override
            public TwoFactorVerificationResult verify(Account account, String code) {
                return TwoFactorVerificationResult.MISMATCH;
            }

            @Override
            public void disable(Account account) {
            }

            @Override
            public String getDisabledMessage() {
                return "";
            }

            @Override
            public String getCodeReusedMessage() {
                return "";
            }

            @Override
            public String getCodeMismatchMessage() {
                return "";
            }

            @Override
            public TwoFactorAttemptPolicy getAttemptPolicy() {
                return policy;
            }
        };
    }

    private Account account;
    private TwoFactorAttemptServiceImpl service;

    @BeforeEach
    public void setUp() {
        account = Account.builder().id(ACCOUNT_ID).email("someone@example.com").build();
        service = new TwoFactorAttemptServiceImpl(twoFactorAttemptRepository, PROPERTIES, twoFactorMethodRegistry);

        lenient().when(twoFactorMethodRegistry.all())
                .thenReturn(List.of(method(TOTP, TOTP_POLICY), method(RECOVERY_CODE, RECOVERY_CODE_POLICY)));
        lenient().when(twoFactorAttemptRepository.findAllByAccountAndMethodAndCreatedAtAfterOrderByCreatedAtAsc(
                any(), any(), any())).thenAnswer(invocation -> {
                    Account queriedAccount = invocation.getArgument(0);
                    String queriedMethod = invocation.getArgument(1);
                    Instant createdAtAfter = invocation.getArgument(2);

                    return rows.stream()
                            .filter(row -> row.attempt().getAccount().equals(queriedAccount))
                            .filter(row -> row.attempt().getMethod().equals(queriedMethod))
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
            String deletedMethod = invocation.getArgument(1);
            rows.removeIf(row -> row.attempt().getAccount().equals(deletedAccount)
                    && row.attempt().getMethod().equals(deletedMethod));
            return null;
        }).when(twoFactorAttemptRepository).deleteAllByAccountAndMethod(any(), any());
    }

    private void givenStoredFailures(String methodName, Instant... instants) {
        for (Instant instant : instants) {
            TwoFactorFailedAttempt attempt = TwoFactorFailedAttempt.builder()
                    .account(account)
                    .method(methodName)
                    .build();
            stampCreatedAt(attempt, instant);
            rows.add(new StoredFailure(attempt, instant));
        }
    }

    private void registerFailures(String methodName, TwoFactorAttemptPolicy policy, int count) {
        for (int failure = 0; failure < count; failure++) {
            service.registerFailure(account, methodName, policy);
        }
    }

    @Test
    public void anAccountWithoutRecordedFailuresHasTheFullAllowance() {
        TwoFactorAttemptState state = service.getStateOf(account, TOTP, TOTP_POLICY);

        assertEquals(TwoFactorAttemptState.EMPTY, state,
                "An account without recorded failures must carry the empty state.");
        assertEquals(5, state.triesLeft(TOTP_POLICY), "An account without recorded failures must get every try.");
        assertNull(state.cooldownRemaining(TOTP_POLICY, Instant.now()),
                "An account without recorded failures must not be locked.");
    }

    @Test
    public void everyWrongCodeIsRecordedAsOneFailure() {
        registerFailures(TOTP, TOTP_POLICY, 4);

        assertEquals(4, rows.size(), "Four wrong codes must be four recorded failures.");
        TwoFactorAttemptState state = service.getStateOf(account, TOTP, TOTP_POLICY);
        assertEquals(4, state.failedAttempts(), "Every recorded failure has to be counted.");
        assertEquals(1, state.triesLeft(TOTP_POLICY), "The fourth wrong code leaves one try.");
    }

    @Test
    public void registeringAFailureHandsBackTheStateThatIncludesIt() {
        TwoFactorAttemptState state = service.registerFailure(account, TOTP, TOTP_POLICY);

        assertEquals(1, state.failedAttempts(),
                "The state a rejection is answered with must already include the failure it was caused by.");
        assertEquals(4, state.triesLeft(TOTP_POLICY),
                "The failure that was just recorded must have cost a try.");
        assertEquals(1, rows.size(), "The failure must be the only recorded one.");
    }

    @Test
    public void aFullAllowanceIsReportedAsALockedState() {
        registerFailures(TOTP, TOTP_POLICY, 5);

        TwoFactorAttemptState state = service.getStateOf(account, TOTP, TOTP_POLICY);

        assertEquals(0, state.triesLeft(TOTP_POLICY), "Nothing is left after the last try was used.");
        assertNotNull(state.cooldownRemaining(TOTP_POLICY, Instant.now()),
                "A full allowance has to report a cooldown for the caller to reject with.");
        assertTrue(state.cooldownRemaining(TOTP_POLICY, Instant.now()).compareTo(Duration.ZERO) > 0,
                "The remaining cooldown must still have time on it right after the last failure.");
    }

    @Test
    public void theCooldownIsAnchoredToTheFirstFailureInsideTheWindow() {
        Instant first = Instant.now().minus(Duration.ofSeconds(10));
        givenStoredFailures(TOTP, first, first.plusSeconds(4), first.plusSeconds(6));

        TwoFactorAttemptState state = service.getStateOf(account, TOTP, TOTP_POLICY);

        assertEquals(3, state.failedAttempts(), "Every failure inside the window has to be counted.");
        assertEquals(first, state.earliestAttemptAt(),
                "Only the first failure of the burst anchors the cooldown, not the latest one.");
    }

    @Test
    public void theStateIsReadFromTheWindowThePolicyDefines() {
        Instant before = Instant.now();
        service.getStateOf(account, TOTP, TOTP_POLICY);
        Instant after = Instant.now();

        ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);
        verify(twoFactorAttemptRepository).findAllByAccountAndMethodAndCreatedAtAfterOrderByCreatedAtAsc(
                eq(account), eq(TOTP), cutoff.capture());

        Instant value = cutoff.getValue();
        assertFalse(value.isBefore(before.minus(Duration.ofSeconds(30))),
                "The failures of the thirty second TOTP window must be read, but the cutoff was " + value + ".");
        assertFalse(value.isAfter(after.minus(Duration.ofSeconds(30))),
                "Failures newer than the window must be read, but the cutoff was " + value + ".");
    }

    @Test
    public void burningOneMethodDoesNotLockTheOthers() {
        registerFailures(TOTP, TOTP_POLICY, 5);

        assertEquals(5, service.getStateOf(account, RECOVERY_CODE, RECOVERY_CODE_POLICY).triesLeft(RECOVERY_CODE_POLICY),
                "Exhausting TOTP must not take recovery codes away.");
    }

    @Test
    public void burningOneMethodDoesNotCloseAnotherAccountsAllowance() {
        registerFailures(TOTP, TOTP_POLICY, 5);

        Account otherAccount = Account.builder().id(UUID.randomUUID()).email("someone-else@example.com").build();

        assertEquals(5, service.getStateOf(otherAccount, TOTP, TOTP_POLICY).triesLeft(TOTP_POLICY),
                "The attempt counter lives on the account, so another account must keep its full allowance.");
    }

    @Test
    public void aCorrectCodeClearsTheCounterOfItsOwnMethod() {
        registerFailures(TOTP, TOTP_POLICY, 1);
        registerFailures(RECOVERY_CODE, RECOVERY_CODE_POLICY, 1);

        service.reset(account, TOTP);

        assertEquals(5, service.getStateOf(account, TOTP, TOTP_POLICY).triesLeft(TOTP_POLICY),
                "A correct code must clear the counter.");
        assertEquals(4, service.getStateOf(account, RECOVERY_CODE, RECOVERY_CODE_POLICY)
                .triesLeft(RECOVERY_CODE_POLICY),
                "Clearing one method must leave the other method's counter alone.");
    }

    @Test
    public void disablingEveryMethodInTurnLeavesNoCounterBehind() {
        registerFailures(TOTP, TOTP_POLICY, 1);
        registerFailures(RECOVERY_CODE, RECOVERY_CODE_POLICY, 1);

        service.reset(account, TOTP);
        service.reset(account, RECOVERY_CODE);

        assertEquals(5, service.getStateOf(account, TOTP, TOTP_POLICY).triesLeft(TOTP_POLICY),
                "An account that disabled every method must start over on each of them.");
        assertEquals(5, service.getStateOf(account, RECOVERY_CODE, RECOVERY_CODE_POLICY)
                .triesLeft(RECOVERY_CODE_POLICY),
                "An account that disabled every method must start over on each of them.");
    }

    @Test
    public void aResetOnlyDeletesTheFailuresOfThatMethodOfThatAccount() {
        registerFailures(TOTP, TOTP_POLICY, 1);
        registerFailures(RECOVERY_CODE, RECOVERY_CODE_POLICY, 1);

        service.reset(account, TOTP);

        verify(twoFactorAttemptRepository).deleteAllByAccountAndMethod(account, TOTP);
        assertEquals(1, rows.size(), "Only the failures of the reset method may be dropped.");
        assertEquals(RECOVERY_CODE, rows.get(0).attempt().getMethod(),
                "The failures of the other method have to survive the reset.");
    }

    @Test
    public void aFailureThatAgedOutOfTheWindowStopsCounting() {
        Instant agedOut = Instant.now().minus(Duration.ofSeconds(31));
        givenStoredFailures(TOTP, agedOut);

        assertEquals(5, service.getStateOf(account, TOTP, TOTP_POLICY).triesLeft(TOTP_POLICY),
                "A failure that slid out of the window must hand its try back.");
    }

    @Test
    public void everyMethodDrawsItsWindowFromItsOwnPolicy() {
        Instant tenMinutesAgo = Instant.now().minus(Duration.ofMinutes(9));

        givenStoredFailures(RECOVERY_CODE, tenMinutesAgo);

        assertEquals(4, service.getStateOf(account, RECOVERY_CODE, RECOVERY_CODE_POLICY)
                .triesLeft(RECOVERY_CODE_POLICY),
                "Recovery codes must count the failures of their own ten minute window.");
        assertEquals(5, service.getStateOf(account, TOTP, TOTP_POLICY).triesLeft(TOTP_POLICY),
                "The same failure must not count towards the thirty second TOTP window.");
    }

    @Test
    public void theScheduledTaskDropsFailuresUsingTheWindowOfEachMethod() {
        Instant before = Instant.now();

        service.scheduledTask();

        Instant after = Instant.now();

        assertCleanupCutoffIsWithin(before, after, TOTP, Duration.ofSeconds(30));
        assertCleanupCutoffIsWithin(before, after, RECOVERY_CODE, Duration.ofMinutes(10));
    }

    @Test
    public void aMethodWithoutAnAttemptPolicyIsNeverCleanedUp() {
        when(twoFactorMethodRegistry.all())
                .thenReturn(List.of(method(TOTP, TOTP_POLICY), method("SOMETHING_ELSE", null)));

        service.scheduledTask();

        verify(twoFactorAttemptRepository).deleteAllByMethodAndCreatedAtBefore(eq(TOTP), any());
        verify(twoFactorAttemptRepository, never()).deleteAllByMethodAndCreatedAtBefore(eq("SOMETHING_ELSE"), any());
    }

    @Test
    public void theCleanupIntervalComesFromTheProperties() {
        assertEquals(Duration.ofDays(1), service.interval(),
                "The scheduled cleanup must run on the configured interval.");
    }

    @Test
    @SuppressWarnings("ThrowableResultIgnored")
    public void theAttemptServiceRefusesIncompleteCalls() {
        assertThrows(NullPointerException.class, () -> service.getStateOf(null, TOTP, TOTP_POLICY));
        assertThrows(NullPointerException.class, () -> service.getStateOf(account, null, TOTP_POLICY));
        assertThrows(NullPointerException.class, () -> service.getStateOf(account, TOTP, null));
        assertThrows(NullPointerException.class, () -> service.registerFailure(null, TOTP, TOTP_POLICY));
        assertThrows(NullPointerException.class, () -> service.registerFailure(account, null, TOTP_POLICY));
        assertThrows(NullPointerException.class, () -> service.registerFailure(account, TOTP, null));
        assertThrows(NullPointerException.class, () -> service.reset(null, TOTP));
        assertThrows(NullPointerException.class, () -> service.reset(account, null));
    }

    private void assertCleanupCutoffIsWithin(
            Instant before, Instant after, String methodName, Duration window) {
        ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);

        verify(twoFactorAttemptRepository).deleteAllByMethodAndCreatedAtBefore(eq(methodName), cutoff.capture());

        Instant value = cutoff.getValue();
        assertFalse(value.isBefore(before.minus(window)),
                "The failures of " + methodName + " have to be dropped once they are older than its window, but the "
                        + "cutoff was " + value + ".");
        assertFalse(value.isAfter(after.minus(window)),
                "The " + methodName + " cutoff must be measured from now, but it was " + value + ".");
    }
}
