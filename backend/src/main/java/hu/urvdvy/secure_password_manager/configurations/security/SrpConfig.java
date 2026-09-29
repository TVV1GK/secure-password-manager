package hu.urvdvy.secure_password_manager.configurations.security;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.agreement.srp.SRP6StandardGroups;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class SrpConfig {

    public static final String HASH_ALGORITHM = "SHA-256";
    public static final int SALT_HEX_LENGTH = 64;

    @Bean
    public SRP6GroupParameters srp6GroupParameters() {
        return SRP6StandardGroups.rfc5054_2048;
    }

    public static Digest newDigest() {
        return new SHA256Digest();
    }
}
