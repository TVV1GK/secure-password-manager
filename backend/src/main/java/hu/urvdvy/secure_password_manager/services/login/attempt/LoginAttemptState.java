package hu.urvdvy.secure_password_manager.services.login.attempt;

import java.time.Duration;

public record LoginAttemptState(

        Duration cooldownRemaining,
        int triesLeft
) {
}
