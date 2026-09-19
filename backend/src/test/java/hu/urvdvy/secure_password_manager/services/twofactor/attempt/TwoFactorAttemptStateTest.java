package hu.urvdvy.secure_password_manager.services.twofactor.attempt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptPolicy;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorAttemptState;

/**
 * The record only holds what was read back from the database. Counting failures
 * and anchoring the cooldown on the first one of the window is the job of the
 * attempt service, so the states here are built directly.
 */
public class TwoFactorAttemptStateTest {

    private static final Instant FIRST_FAILURE = Instant.parse("2026-01-01T00:00:00Z");
    private static final TwoFactorAttemptPolicy RECOVERY = new TwoFactorAttemptPolicy(Duration.ofMinutes(10), 5);

    private static Instant afterMinutes(long minutes) {
        return FIRST_FAILURE.plus(Duration.ofMinutes(minutes));
    }

    private static boolean isLocked(TwoFactorAttemptState state, TwoFactorAttemptPolicy policy, Instant now) {
        Duration remaining = state.cooldownRemaining(policy, now);

        return remaining != null && !remaining.isZero();
    }

    private static TwoFactorAttemptState failures(int count, Instant earliestAttemptAt) {
        return new TwoFactorAttemptState(count, earliestAttemptAt);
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
        for (int failure = 1; failure <= 5; failure++) {
            TwoFactorAttemptState state = failures(failure, FIRST_FAILURE);

            assertEquals(5 - failure, state.triesLeft(RECOVERY),
                    "Failure number " + failure + " must leave the rest of the allowance.");
            assertEquals(FIRST_FAILURE, state.earliestAttemptAt(),
                    "The first failure stays the anchor of the cooldown until it expires.");
        }
    }

    @Test
    public void aFullCounterLocksTheTypeForTheConfiguredWindow() {
        TwoFactorAttemptState locked = failures(5, FIRST_FAILURE);

        assertTrue(isLocked(locked, RECOVERY, FIRST_FAILURE), "Five failures inside one window must lock the type.");
        assertEquals(Duration.ofMinutes(10), locked.cooldownRemaining(RECOVERY, FIRST_FAILURE),
                "A full counter must lock the type until the window it started in expires.");
        assertEquals(Duration.ofSeconds(30), locked.cooldownRemaining(RECOVERY,
                FIRST_FAILURE.plus(Duration.ofMinutes(9)).plusSeconds(30)),
                "The lock must count down from the first failure.");
        assertFalse(isLocked(locked, RECOVERY, afterMinutes(10)),
                "The lock must be over once the window of the first failure passed.");
        assertEquals(Duration.ZERO, locked.cooldownRemaining(RECOVERY, afterMinutes(10)),
                "An elapsed cooldown has nothing left to wait for.");
    }

    @Test
    public void aCounterBelowTheLimitIsNeverLocked() {
        TwoFactorAttemptState oneShort = failures(4, FIRST_FAILURE);

        assertFalse(isLocked(oneShort, RECOVERY, FIRST_FAILURE),
                "One try left is not a lock, it is the last chance to submit a correct code.");
        assertNull(oneShort.cooldownRemaining(RECOVERY, afterMinutes(1000)),
                "A counter below the limit must report no cooldown at all.");
    }

    @Test
    public void aCounterPastTheLimitStillOffersNoTries() {
        TwoFactorAttemptState pastTheLimit = failures(6, FIRST_FAILURE);

        assertEquals(6, pastTheLimit.failedAttempts(),
                "The record must not age a failure out on its own, the window is applied by the repository.");
        assertEquals(0, pastTheLimit.triesLeft(RECOVERY), "A counter past the limit still has no tries to offer.");
        assertTrue(isLocked(pastTheLimit, RECOVERY, afterMinutes(5)),
                "The window of the recorded failures has not passed yet, so the type is still locked.");
        assertFalse(isLocked(pastTheLimit, RECOVERY, afterMinutes(10)),
                "Once the window of the first failure passed the lock is over.");
    }

    @Test
    public void aSingleFailureInAFreshWindowLeavesTheRestOfTheAllowance() {
        TwoFactorAttemptState fresh = failures(1, afterMinutes(10));

        assertEquals(1, fresh.failedAttempts(),
                "A failure after the window must be counted as the first of a fresh allowance.");
        assertEquals(afterMinutes(10), fresh.earliestAttemptAt(),
                "The fresh burst must anchor its own cooldown, not inherit the expired one.");
        assertEquals(4, fresh.triesLeft(RECOVERY), "A fresh allowance must hand back every try but the used one.");
        assertFalse(isLocked(fresh, RECOVERY, afterMinutes(10)),
                "One failure is nowhere near exhausting the allowance.");
    }

    @Test
    public void aLockLastsOnlyUntilTheWindowOfItsOwnAnchorExpires() {
        TwoFactorAttemptState locked = failures(5, FIRST_FAILURE);

        assertTrue(isLocked(locked, RECOVERY, afterMinutes(9)),
                "The window of the recorded failures has not passed yet, so the type is still locked.");
        assertFalse(isLocked(locked, RECOVERY, afterMinutes(10)),
                "Once the window of the anchored failure passed the lock is over.");
    }

    @Test
    public void theAllowanceNeverDropsBelowZero() {
        assertEquals(0, failures(9, FIRST_FAILURE).triesLeft(RECOVERY),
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
