package hu.urvdvy.secure_password_manager.configurations.security;

import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.env.Environment;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthenticatedAuthorizationManager;
import org.springframework.security.authorization.AuthorityAuthorizationManager;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationManagers;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import hu.urvdvy.secure_password_manager.configurations.ProfileValidator;
import hu.urvdvy.secure_password_manager.configurations.properties.OriginProperties;
import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    private static final PathPatternRequestMatcher ACTUATOR_HEALTH = PathPatternRequestMatcher
            .pathPattern(HttpMethod.GET, "/actuator/health");

    private static final PathPatternRequestMatcher REGISTRATION_MODULUS = PathPatternRequestMatcher
            .pathPattern(HttpMethod.GET, "/api/v1/auth/register/modulus");
    private static final PathPatternRequestMatcher REGISTRATION_ENDPOINTS = PathPatternRequestMatcher
            .pathPattern("/api/v1/auth/register/**");

    private static final PathPatternRequestMatcher LOGIN_SECOND_FACTOR_SUBMISSION = PathPatternRequestMatcher
            .pathPattern(HttpMethod.POST, "/api/v1/auth/login/2fa");
    private static final PathPatternRequestMatcher LOGIN_SECOND_FACTOR_CHALLENGE = PathPatternRequestMatcher
            .pathPattern(HttpMethod.POST, "/api/v1/auth/login/2fa/challenge");
    private static final PathPatternRequestMatcher LOGIN_ENDPOINTS = PathPatternRequestMatcher
            .pathPattern("/api/v1/auth/login/**");

    private static final PathPatternRequestMatcher TWO_FACTOR_SETTINGS = PathPatternRequestMatcher
            .pathPattern(HttpMethod.GET, "/api/v1/auth/2fa");
    private static final PathPatternRequestMatcher TWO_FACTOR_ENDPOINTS = PathPatternRequestMatcher
            .pathPattern("/api/v1/auth/2fa/**");

	private static final PathPatternRequestMatcher LOGOUT_ENDPOINT = PathPatternRequestMatcher
            .pathPattern(HttpMethod.DELETE, "/api/v1/logout");

    private static final PathPatternRequestMatcher AUTH_ENDPOINTS = PathPatternRequestMatcher
            .pathPattern("/api/v1/auth/**");

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http,
            SecurityContextRepository securityContextRepository,
            SessionResolver sessionResolver,
            LocalizationService ls,
            Environment environment) {
        boolean exposeCause = environment.matchesProfiles(ProfileValidator.PROFILE_DEV);

        return http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED))
                .securityContext(context -> context
                        .securityContextRepository(securityContextRepository))
                .formLogin(form -> form.disable())
                .httpBasic(httpBasic -> httpBasic.disable())
                .exceptionHandling(exceptionHandling -> exceptionHandling
                        .authenticationEntryPoint(new ApiAuthenticationEntryPoint(ls, exposeCause))
                        .accessDeniedHandler(new ApiAccessDeniedHandler(ls, exposeCause)))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(ACTUATOR_HEALTH).permitAll()

                        .requestMatchers(REGISTRATION_MODULUS).permitAll()
                        .requestMatchers(REGISTRATION_ENDPOINTS).access(anonymousOrPendingTwoFactor())

                        .requestMatchers(LOGIN_SECOND_FACTOR_SUBMISSION).hasAuthority(
                                PendingTwoFactorAuthenticationToken.AUTHORITY)
                        .requestMatchers(LOGIN_SECOND_FACTOR_CHALLENGE).hasAuthority(
                                PendingTwoFactorAuthenticationToken.AUTHORITY)
                        .requestMatchers(LOGIN_ENDPOINTS).access(anonymousOrPendingTwoFactor())

                        .requestMatchers(TWO_FACTOR_SETTINGS).authenticated()
                        .requestMatchers(TWO_FACTOR_ENDPOINTS).fullyAuthenticated()

						.requestMatchers(LOGOUT_ENDPOINT).authenticated()

                        .requestMatchers(AUTH_ENDPOINTS).permitAll()

                        .anyRequest().fullyAuthenticated())
                .addFilterAfter(
                        new PendingTwoFactorExpiryFilter(sessionResolver),
                        SecurityContextHolderFilter.class)
                .build();
    }

    private static AuthorizationManager<RequestAuthorizationContext> anonymousOrPendingTwoFactor() {
        return AuthorizationManagers.anyOf(
                AuthenticatedAuthorizationManager.<RequestAuthorizationContext>anonymous(),
                AuthorityAuthorizationManager.<RequestAuthorizationContext>hasAuthority(
                        PendingTwoFactorAuthenticationToken.AUTHORITY));
    }

    @Bean
    public SecurityContextRepository securityContextRepository() {
        return new HttpSessionSecurityContextRepository();
    }

    @Bean
    public FilterRegistrationBean<OriginSecretFilter> originSecretFilter(
            OriginProperties properties,
            LocalizationService ls) {
        FilterRegistrationBean<OriginSecretFilter> registration =
                new FilterRegistrationBean<>(new OriginSecretFilter(properties, ls));
        registration.setEnabled(properties.enabled());
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
        registration.addUrlPatterns("/*");
        return registration;
    }
}
