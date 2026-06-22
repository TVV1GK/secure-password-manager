package hu.urvdvy.secure_password_manager.security;

import com.nimbusds.srp6.SRP6CryptoParams;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SrpConfig {

    private final int N_BITSIZE;
    private final String H;

    public SrpConfig(@Value("${spm.srp.N-bitsize}") int NBitsize,
                     @Value("${spm.srp.H}") String H) {
        this.N_BITSIZE = NBitsize;
        this.H = H;
    }

    @Bean
    public SRP6CryptoParams srp6CryptoParams() {
        return SRP6CryptoParams.getInstance(N_BITSIZE, H);
    }
}
