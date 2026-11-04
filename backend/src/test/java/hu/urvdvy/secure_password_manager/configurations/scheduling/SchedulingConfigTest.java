package hu.urvdvy.secure_password_manager.configurations.scheduling;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.time.Duration;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.scheduling.config.IntervalTask;
import org.springframework.scheduling.config.ScheduledTaskRegistrar;

public class SchedulingConfigTest {

    private static final Duration INTERVAL = Duration.ofHours(24);
    private static final Duration OTHER_INTERVAL = Duration.ofMinutes(30);

    private static Scheduling scheduling(boolean enabled, Duration interval) {
        Scheduling scheduling = mock(Scheduling.class);
        when(scheduling.isEnabled()).thenReturn(enabled);
        when(scheduling.interval()).thenReturn(interval);
        return scheduling;
    }

    private static List<IntervalTask> configure(List<Scheduling> schedulings) {
        ScheduledTaskRegistrar taskRegistrar = new ScheduledTaskRegistrar();
        new SchedulingConfig(schedulings).configureTasks(taskRegistrar);
        return taskRegistrar.getFixedDelayTaskList();
    }

    @Test
    public void registersFixedDelayTaskAndRunsTheScheduledTask() {
        Scheduling enabled = scheduling(true, INTERVAL);
        Scheduling disabled = scheduling(false, OTHER_INTERVAL);

        List<IntervalTask> tasks = configure(List.of(enabled, disabled));

        assertEquals(1, tasks.size());
        assertEquals(INTERVAL, tasks.get(0).getIntervalDuration());

        verify(enabled, never()).scheduledTask();
        tasks.get(0).getRunnable().run();
        verify(enabled).scheduledTask();
    }

    @Test
    public void isEnabledDefaultsToTrue() {
        Scheduling scheduling = new Scheduling() {
            @Override
            public void scheduledTask() {
            }

            @Override
            public Duration interval() {
                return INTERVAL;
            }
        };

        assertTrue(scheduling.isEnabled());
    }
}
