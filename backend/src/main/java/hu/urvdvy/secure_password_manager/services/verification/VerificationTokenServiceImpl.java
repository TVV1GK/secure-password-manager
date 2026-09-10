package hu.urvdvy.secure_password_manager.services.verification;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.entities.VerificationToken;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.VerificationTokenMethodRepository;
import hu.urvdvy.secure_password_manager.repositories.VerificationTokenRepository;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class VerificationTokenServiceImpl implements VerificationTokenService {

    private static final int TOKEN_BYTES = 32;
    private static final String TOKEN_HASH_ALGORITHM = "SHA-256";

    private final VerificationTokenRepository verificationTokenRepository;
    private final VerificationTokenMethodRepository verificationTokenMethodRepository;
    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${spm.verification.token-ttl}")
    private long tokenTtl;

    @Override
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public String issueToken(String accessKey, List<? extends VerificationRequest<?>> verifications) {
        String rawToken = generateToken();

        VerificationToken token = VerificationToken.builder()
                .tokenHash(hashToken(rawToken))
                .accessKey(accessKey)
                .expiresAt(Instant.now().plus(tokenTtl, ChronoUnit.MILLIS))
                .build();
        VerificationToken savedToken = verificationTokenRepository.save(token);

        verifications.forEach(verification -> process(savedToken, verification));

        return rawToken;
    }

    @Override
    @Transactional
    public VerificationToken requireNonExpiredToken(String rawToken) {
        VerificationToken token = verificationTokenRepository.findByTokenHash(hashToken(rawToken))
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "Invalid verification token."));
        if (token.getExpiresAt().isBefore(Instant.now())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Verification token has expired.");
        }
        return token;
    }

    @Override
    @Transactional
    public VerificationTokenMethod requireNonExpiredTokenMethod(String rawToken, String methodName) {
        VerificationToken token = requireNonExpiredToken(rawToken);
        VerificationTokenMethod tokenMethod = verificationTokenMethodRepository
                .findByVerificationTokenAndMethodName(token, methodName)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST, "Invalid verification method."));
        return tokenMethod;
    }

    @Override
    @Transactional
    public List<VerificationTokenMethod> requireAllNonExpiredTokenMethods(String rawToken) {
        VerificationToken token = requireNonExpiredToken(rawToken);
        return verificationTokenMethodRepository.findAllByVerificationToken(token);
    }

    @Override
    @Transactional
    public void markVerified(String rawToken, String methodName) {
        VerificationTokenMethod tokenMethod = requireNonExpiredTokenMethod(rawToken, methodName);
        tokenMethod.setVerified(true);
        verificationTokenMethodRepository.save(tokenMethod);
    }

    @Scheduled(fixedDelayString = "${spm.verification.cleanup-delay}")
    @Transactional
    public void deleteExpiredTokens() {
        Instant now = Instant.now();
        verificationTokenRepository.deleteAllByExpiresAtBefore(now);
    }

    private String generateToken() {
        byte[] bytes = new byte[TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String hashToken(String rawToken) {
        try {
            MessageDigest digester = MessageDigest.getInstance(TOKEN_HASH_ALGORITHM);
            byte[] hash = digester.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException _) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                    TOKEN_HASH_ALGORITHM + " algorithm not available.");
        }
    }

    private <P> void process(VerificationToken token, VerificationRequest<P> verification) {
        if (verification.method().isEnabled()) {
            VerificationTokenMethod method = VerificationTokenMethod.builder()
                    .methodName(verification.method().getMethodName())
                    .verificationToken(token)
                    .build();
            VerificationTokenMethod savedMethod = verificationTokenMethodRepository.save(method);

            verification.method().createVerificationEntry(savedMethod, verification.properties());
        }
    }
}
