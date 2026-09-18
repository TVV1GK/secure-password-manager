package hu.urvdvy.secure_password_manager.configurations.scheduling;

import java.util.List;

import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.SchedulingConfigurer;
import org.springframework.scheduling.config.ScheduledTaskRegistrar;

import lombok.RequiredArgsConstructor;

@Configuration
@ConditionalOnBooleanProperty(name = "spm.scheduling.enabled")
@EnableScheduling
@RequiredArgsConstructor
public class SchedulingConfig implements SchedulingConfigurer {

    private final List<Scheduling> schedulings;

    @Override
    public void configureTasks(ScheduledTaskRegistrar taskRegistrar) {
        schedulings.stream().filter(s -> s.isEnabled()).forEach(scheduling -> {
            taskRegistrar.addFixedDelayTask(scheduling::scheduledTask, scheduling.interval());
        });
    }
}
