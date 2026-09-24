package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.properties.TotpUsedTimeStepProperties;
import hu.urvdvy.secure_password_manager.configurations.scheduling.Scheduling;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TotpUsedTimeStep;
import hu.urvdvy.secure_password_manager.repositories.TotpUsedTimeStepRepository;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class TotpUsedTimeStepServiceImpl implements TotpUsedTimeStepService, Scheduling {

    private final TotpUsedTimeStepRepository totpUsedTimeStepRepository;
    private final TotpUsedTimeStepProperties totpUsedTimeStepProperties;

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public boolean claim(Account account, long timeStep) {
        Objects.requireNonNull(account, "The account must not be null.");

        if (totpUsedTimeStepRepository.existsByAccountAndTimeStep(account, timeStep)) {
            return false;
        }

        totpUsedTimeStepRepository.saveAndFlush(TotpUsedTimeStep.builder()
                .account(account)
                .timeStep(timeStep)
                .build());
        return true;
    }

    @Override
    public void deleteAllByAccount(Account account) {
        Objects.requireNonNull(account, "The account must not be null.");
        totpUsedTimeStepRepository.deleteAllByAccount(account);
    }

    @Override
    @Transactional
    public void scheduledTask() {
        totpUsedTimeStepRepository.deleteAllByCreatedAtBefore(
                Instant.now().minus(TotpCodeService.TIME_STEP * 2, ChronoUnit.SECONDS));
    }

    @Override
    public Duration interval() {
        return totpUsedTimeStepProperties.cleanupInterval();
    }
}
