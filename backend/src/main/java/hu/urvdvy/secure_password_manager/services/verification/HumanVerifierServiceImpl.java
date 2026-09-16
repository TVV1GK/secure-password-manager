package hu.urvdvy.secure_password_manager.services.verification;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.configurations.security.SessionResolver;
import hu.urvdvy.secure_password_manager.entities.VerificationToken;
import hu.urvdvy.secure_password_manager.entities.VerificationTokenMethod;
import hu.urvdvy.secure_password_manager.exceptions.AllMethodsDisabledException;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.HumanVerificationRequiredException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import jakarta.persistence.EntityNotFoundException;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class HumanVerifierServiceImpl implements HumanVerifierService {

    public static final String TOKEN_HEADER = "X-SPM-Verification-Token";

    private final VerificationTokenService verificationTokenService;
    private final SessionResolver sessionResolver;
    private final LocalizationService ls;

    @Override
    public <T> void requireVerified(
            String accessKey,
            VerificationRequest<T> verifications) {
        requireVerified(accessKey, List.of(verifications));
    }

    @Override
    public void requireVerified(
            String accessKey,
            List<? extends VerificationRequest<?>> verifications) {
        String rawToken = sessionResolver.getRequest().getHeader(TOKEN_HEADER);

        if (rawToken == null || rawToken.isBlank()) {
            try {
                issueNewTokenAndThrow(accessKey, verifications);
            } catch (AllMethodsDisabledException _) {
                // If all methods are disabled, we don't require verification.
                return;
            }
        }

        VerificationToken token;
        try {
            token = verificationTokenService.requireNonExpiredToken(rawToken);
        } catch (EntityNotFoundException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.invalid"), e);
        }
        if (token == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.expired"));
        }
        if (!token.getAccessKey().equals(accessKey)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.differentPurpose"));
        }

        List<VerificationTokenMethod> tokenMethods;
        try {
            tokenMethods = verificationTokenService.requireAllNonExpiredTokenMethods(rawToken);
        } catch (EntityNotFoundException e) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.invalid"), e);
        }
        if (tokenMethods == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.expired"));
        }

        Map<VerificationRequest<?>, VerificationTokenMethod> tokenMethodsMap = new HashMap<>();
        try {
            verifications.forEach(verification -> {
                if (verification.method().isEnabled()) {
                    String methodName = verification.method().getMethodName();
                    Optional<VerificationTokenMethod> tokenMethod = tokenMethods.stream()
                            .filter(tm -> tm.getMethodName().equals(methodName))
                            .findFirst();

                    if (tokenMethod.isEmpty()) {
                        issueNewTokenAndThrow(accessKey, verifications);
                    }

                    if (!tokenMethod.get().isVerified()) {
                        throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.verification.token.notVerified"));
                    }

                    tokenMethodsMap.put(verification, tokenMethod.get());
                }
            });
        } catch (AllMethodsDisabledException _) {
            // If all methods are disabled, we don't require verification.
            return;
        }
        tokenMethodsMap.forEach((verification, tokenMethod) -> {
            validateVerifications(tokenMethod, verification);
        });
    }

    private void issueNewTokenAndThrow(String accessKey, List<? extends VerificationRequest<?>> verifications)
            throws AllMethodsDisabledException {
        String newToken = verificationTokenService.issueToken(accessKey, verifications);
        Set<String> requiredMethods = verifications.stream()
                .map(verification -> verification.method().getMethodName())
                .sorted()
                .collect(Collectors.toSet());
        throw new HumanVerificationRequiredException(ls.t("error.verification.required"), newToken, requiredMethods);
    }

    private <P> void validateVerifications(VerificationTokenMethod tokenMethod, VerificationRequest<P> verification) {
        verification.method().onSuccessfulVerification(tokenMethod, verification.properties());
    }
}
