package hu.urvdvy.secure_password_manager.services.localization;

import java.time.Duration;
import java.util.Locale;

import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.stereotype.Service;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class LocalizationService {

    private final MessageSource messageSource;

    public String t(String code, Object... args) {
        Locale locale = LocaleContextHolder.getLocale();
        if (args != null) {
            for (int i = 0; i < args.length; i++) {
                if (args[i] instanceof Duration duration) {
                    args[i] = convertDurationToHumanReadable(duration);
                }
            }
        }
        return messageSource.getMessage(code, args != null && args.length == 0 ? null : args, locale);
    }

    public String convertDurationToHumanReadable(Duration duration) {
        return convertDurationToHumanReadable(duration, RoundDurationUnit.SECOND);
    }

    public String convertDurationToHumanReadable(Duration duration, RoundDurationUnit roundTo) {
        StringBuilder sb = new StringBuilder();

        int remainingHours = duration.toHoursPart();
        int remainingMinutes = duration.toMinutesPart();
        int remainingSeconds = duration.toSecondsPart();

        switch (roundTo) {
            case HOUR -> {
                if (remainingMinutes != 0 || remainingSeconds != 0) {
                    remainingHours++;
                } else if (remainingHours == 0) {
                    remainingHours = 1;
                }
            }
            case MINUTE -> {
                if (remainingSeconds != 0) {
                    remainingMinutes++;
                    if (remainingMinutes == 60) {
                        remainingHours++;
                        remainingMinutes = 0;
                    }
                } else if (remainingHours == 0 && remainingMinutes == 0) {
                    remainingMinutes = 1;
                }
            }
            case SECOND -> {
                if (remainingHours == 0 && remainingMinutes == 0 && remainingSeconds == 0) {
                    remainingSeconds = 1;
                }
            }
        }

        if (remainingHours > 0) {
            String hoursText = remainingHours == 1 ? t("time.hour") : t("time.hours");
            sb.append(remainingHours).append(" ").append(hoursText);
        }
        if (RoundDurationUnit.HOUR.equals(roundTo)) {
            return sb.toString();
        }

        if (remainingMinutes > 0 || (!sb.isEmpty() && RoundDurationUnit.SECOND.equals(roundTo))) {
            sb.append(sb.isEmpty() ? "" : " ");
            String minutesText = remainingMinutes == 1 ? t("time.minute") : t("time.minutes");
            sb.append(remainingMinutes).append(" ").append(minutesText);
        }
        if (RoundDurationUnit.MINUTE.equals(roundTo)) {
            return sb.toString();
        }

        if (remainingSeconds > 0) {
            sb.append(sb.isEmpty() ? "" : " ");
            String secondsText = remainingSeconds == 1 ? t("time.second") : t("time.seconds");
            sb.append(remainingSeconds).append(" ").append(secondsText);
        }

        return sb.toString();
    }

    public enum RoundDurationUnit {
        HOUR,
        MINUTE,
        SECOND
    }
}
