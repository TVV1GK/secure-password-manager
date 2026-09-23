package hu.urvdvy.secure_password_manager.services.localization;

import java.time.Duration;

public interface LocalizationService {

    String t(String code, Object... args);

    default String convertDurationToHumanReadable(Duration duration) {
        return convertDurationToHumanReadable(duration, RoundDurationUnit.SECOND);
    }

    String convertDurationToHumanReadable(Duration duration, RoundDurationUnit roundTo);

    public enum RoundDurationUnit {
        HOUR,
        MINUTE,
        SECOND
    }
}
