package hu.urvdvy.secure_password_manager.configurations.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import com.nimbusds.srp6.SRP6CryptoParams;

@Configuration
public class SrpConfig {

    public static final int N_BITSIZE = 2048;
    public static final String H = "SHA-256";

    @Bean
    public SRP6CryptoParams srp6CryptoParams() {
        return SRP6CryptoParams.getInstance(N_BITSIZE, H);
    }
}
