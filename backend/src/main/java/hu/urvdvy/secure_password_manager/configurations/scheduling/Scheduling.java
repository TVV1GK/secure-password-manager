package hu.urvdvy.secure_password_manager.configurations.scheduling;

import java.time.Duration;

public interface Scheduling {

    public default boolean isEnabled() {
        return true;
    }

    public void scheduledTask();

    public Duration interval();
}
