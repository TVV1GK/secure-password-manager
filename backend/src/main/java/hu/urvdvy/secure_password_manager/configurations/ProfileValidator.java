package hu.urvdvy.secure_password_manager.configurations;

import java.util.List;

import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.boot.SpringApplication;
import org.springframework.core.env.ConfigurableEnvironment;

public class ProfileValidator implements EnvironmentPostProcessor {

    public static final String PROFILE_DEV = "dev";
    public static final String PROFILE_PROD = "prod";
    public static final String PROFILE_TEST = "test";

    private static final List<String> ACCEPTED_PROFILES = List.of(
            PROFILE_DEV,
            PROFILE_PROD,
            PROFILE_TEST
    );

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        String[] activeProfiles = environment.getActiveProfiles();

        if (activeProfiles.length == 0) {
            throw new IllegalStateException(
                "No active profile set. Accepted profiles: " + ACCEPTED_PROFILES);
        }
        
        for (String profile : activeProfiles) {
            if (!ACCEPTED_PROFILES.contains(profile)) {
                throw new IllegalStateException(
                    "Invalid profile: '" + profile + "'. Accepted profiles: " + ACCEPTED_PROFILES);
            }
        }
    }
}
