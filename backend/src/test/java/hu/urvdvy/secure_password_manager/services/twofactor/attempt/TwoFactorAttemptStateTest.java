package hu.urvdvy.secure_password_manager.services.twofactor.attempt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.configurations.properties.TwoFactorAttemptPolicy;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptState;

public class TwoFactorAttemptStateTest {

    private static final Instant FIRST_FAILURE = Instant.parse("2026-01-01T00:00:00Z");
    private static final TwoFactorAttemptPolicy RECOVERY = new TwoFactorAttemptPolicy(Duration.ofMinutes(10), 5);

    private static Instant afterMinutes(long minutes) {
        return FIRST_FAILURE.plus(Duration.ofMinutes(minutes));
    }

    private static boolean isLocked(TwoFactorAttemptState state, TwoFactorAttemptPolicy policy, Instant now) {
        return !state.cooldownRemaining(policy, now).isZero();
    }

    @Test
    public void anAccountWithoutRecordedFailuresHasTheFullAllowance() {
        assertEquals(5, TwoFactorAttemptState.EMPTY.triesLeft(RECOVERY),
                "An account that never failed must get every try.");
        assertFalse(isLocked(TwoFactorAttemptState.EMPTY, RECOVERY, FIRST_FAILURE),
                "An account that never failed must not be locked.");
        assertNull(TwoFactorAttemptState.EMPTY.earliestAttemptAt(),
                "An account without failures has no anchor for a cooldown.");
    }

    @Test
    public void everyFailureCostsExactlyOneTry() {
        TwoFactorAttemptState state = TwoFactorAttemptState.EMPTY;

        for (int failure = 1; failure <= 5; failure++) {
            state = state.withFailure(FIRST_FAILURE);
            assertEquals(5 - failure, state.triesLeft(RECOVERY),
                    "Failure number " + failure + " must leave the rest of the allowance.");
        }

        assertEquals(FIRST_FAILURE, state.earliestAttemptAt(),
                "The first failure stays the anchor of the cooldown until it expires.");
    }

    @Test
    public void theCooldownStaysAnchoredToTheFirstFailureAndNotToTheLatestOne() {
        TwoFactorAttemptState state = TwoFactorAttemptState.EMPTY.withFailure(FIRST_FAILURE);
        state = state.withFailure(afterMinutes(4)).withFailure(afterMinutes(6));

        assertEquals(FIRST_FAILURE, state.earliestAttemptAt(),
                "Only the first failure of the burst anchors the cooldown.");
    }

    @Test
    public void aFullCounterLocksTheTypeForTheConfiguredWindow() {
        TwoFactorAttemptState locked = new TwoFactorAttemptState(5, FIRST_FAILURE);

        assertTrue(isLocked(locked, RECOVERY, FIRST_FAILURE), "Five failures inside one window must lock the type.");
        assertEquals(Duration.ofMinutes(10), locked.cooldownRemaining(RECOVERY, FIRST_FAILURE),
                "A full counter must lock the type until the window it started in expires.");
        assertEquals(Duration.ofSeconds(30), new TwoFactorAttemptState(5, FIRST_FAILURE).cooldownRemaining(RECOVERY,
                FIRST_FAILURE.plus(Duration.ofMinutes(9)).plusSeconds(30)),
                "The lock must count down from the first failure.");
        assertFalse(isLocked(locked, RECOVERY, afterMinutes(10)),
                "The lock must be over once the window of the first failure passed.");
        assertEquals(Duration.ZERO, locked.cooldownRemaining(RECOVERY, afterMinutes(10)),
                "An elapsed cooldown has nothing left to wait for.");
    }

    @Test
    public void aCounterBelowTheLimitIsNeverLocked() {
        TwoFactorAttemptState oneShort = new TwoFactorAttemptState(4, FIRST_FAILURE);

        assertFalse(isLocked(oneShort, RECOVERY, FIRST_FAILURE),
                "One try left is not a lock, it is the last chance to submit a correct code.");
        assertEquals(Duration.ZERO, oneShort.cooldownRemaining(RECOVERY, afterMinutes(1000)),
                "A counter below the limit has no cooldown to count down.");
    }

    @Test
    public void aCounterOfFailuresKeepsCountingUntilTheWindowDropsThem() {
        TwoFactorAttemptState locked = new TwoFactorAttemptState(5, FIRST_FAILURE);

        TwoFactorAttemptState afterTheWindow = locked.withFailure(afterMinutes(10));

        assertEquals(6, afterTheWindow.failedAttempts(),
                "The record must not age a failure out on its own, the window is applied by the repository.");
        assertEquals(FIRST_FAILURE, afterTheWindow.earliestAttemptAt(),
                "The anchor must not move, the cooldown of the original window is what has to be waited out.");
        assertEquals(0, afterTheWindow.triesLeft(RECOVERY), "A counter past the limit still has no tries to offer.");

        TwoFactorAttemptState afterFiveMinutes = locked.withFailure(afterMinutes(5));
        assertTrue(isLocked(afterFiveMinutes, RECOVERY, afterMinutes(5)),
                "The window of the recorded failures has not passed yet, so the type is still locked.");
        assertFalse(isLocked(afterTheWindow, RECOVERY, afterMinutes(10)),
                "Once the window of the first failure passed the lock is over.");
    }

    @Test
    public void aFreshBurstAfterTheWindowRunsOutStartsFromTheFullAllowance() {
        TwoFactorAttemptState fresh = TwoFactorAttemptState.EMPTY.withFailure(afterMinutes(10));

        assertEquals(1, fresh.failedAttempts(),
                "A failure after the window must be counted as the first of a fresh allowance.");
        assertEquals(afterMinutes(10), fresh.earliestAttemptAt(),
                "The fresh burst must anchor its own cooldown, not inherit the expired one.");
        assertEquals(4, fresh.triesLeft(RECOVERY), "A fresh allowance must hand back every try but the used one.");
        assertFalse(isLocked(fresh, RECOVERY, afterMinutes(10)),
                "One failure is nowhere near exhausting the allowance.");
    }

    @Test
    public void theAnchorStaysPutWhenTheSameWindowKeepsCountingFailures() {
        TwoFactorAttemptState state = new TwoFactorAttemptState(3, FIRST_FAILURE);

        TwoFactorAttemptState afterNewFailure = state.withFailure(afterMinutes(1));

        assertEquals(4, afterNewFailure.failedAttempts(), "A failure inside the window must add to the count.");
        assertEquals(FIRST_FAILURE, afterNewFailure.earliestAttemptAt(),
                "A failure inside the window must not move the anchor.");
    }

    @Test
    public void theAllowanceNeverDropsBelowZero() {
        assertEquals(0, new TwoFactorAttemptState(9, FIRST_FAILURE).triesLeft(RECOVERY),
                "More recorded failures than the limit must report no tries instead of a negative number.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void anImpossibleStateIsRejectedInsteadOfSilentlyAccepted() {
        assertThrows(IllegalArgumentException.class, () -> new TwoFactorAttemptState(-1, FIRST_FAILURE),
                "A negative failure count must not be representable.");
        assertThrows(IllegalArgumentException.class, () -> new TwoFactorAttemptState(3, null),
                "Recorded failures must carry the instant they started at.");
        assertThrows(IllegalArgumentException.class, () -> new TwoFactorAttemptState(0, FIRST_FAILURE),
                "A counter of zero must not carry an anchor, otherwise it would lock without any failure.");
    }

    @Test
    @SuppressWarnings("ThrowableResultOfMethodCallIgnored")
    public void thePolicyRefusesLimitsThatWouldLockEveryAccountOut() {
        assertThrows(IllegalArgumentException.class, () -> new TwoFactorAttemptPolicy(Duration.ofMinutes(10), 0),
                "A limit of zero would reject the first correct code too.");
        assertThrows(IllegalArgumentException.class, () -> new TwoFactorAttemptPolicy(Duration.ZERO, 5),
                "A zero window would never expire a failure.");
        assertThrows(IllegalArgumentException.class, () -> new TwoFactorAttemptPolicy(null, 5),
                "A missing window must not start the application.");
    }

    @Test
    public void thePolicyStatesTheWindowAndTheLimitItWasConfiguredWith() {
        TwoFactorAttemptPolicy totp = new TwoFactorAttemptPolicy(Duration.ofSeconds(30), 5);

        assertEquals(Duration.ofSeconds(30), totp.window(), "The TOTP window must be the configured thirty seconds.");
        assertEquals(5, totp.maxAttempts(), "The TOTP limit must be the configured five attempts.");
    }
}
