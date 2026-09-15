package hu.urvdvy.secure_password_manager.services.twofactor.recoverycode;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.apache.commons.lang3.StringUtils.trimToNull;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorRecoveryCode;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorRecoveryCodeRepository;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorVerificationResult;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class RecoveryCodeServiceImpl implements RecoveryCodeService {

    public static final int RECOVERY_CODE_COUNT = 10;
    public static final int RECOVERY_CODE_LENGTH = 8;
    private static final String RECOVERY_CODE_CHARSET = "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789";

    private final TwoFactorRecoveryCodeRepository twoFactorRecoveryCodeRepository;
    private final SecretGeneratorService secretGeneratorService;

    @Override
    @Transactional
    public List<String> generate(Account account) {
        if (hasRecoveryCodes(account)) {
            return null;
        }

        return issue(account);
    }

    @Override
    @Transactional
    public List<String> regenerate(Account account) {
        deleteAll(account);
        return issue(account);
    }

    @Override
    @Transactional
    public TwoFactorVerificationResult redeem(Account account, String code) {
        String normalizedCode = normalize(code);
        if (normalizedCode == null) {
            return TwoFactorVerificationResult.MISMATCH;
        }

        TwoFactorRecoveryCode matchingCode = twoFactorRecoveryCodeRepository
                .findByAccountAndCodeHash(account, secretGeneratorService.hashKeyed(normalizedCode))
                .orElse(null);

        if (matchingCode != null) {
            if (matchingCode.getUsedAt() != null) {
                return TwoFactorVerificationResult.REUSED;
            }

            matchingCode.setUsedAt(Instant.now());
            twoFactorRecoveryCodeRepository.save(matchingCode);
            return TwoFactorVerificationResult.MATCHED;
        }

        return TwoFactorVerificationResult.MISMATCH;
    }

    @Override
    @Transactional(readOnly = true)
    public long countRemaining(Account account) {
        return twoFactorRecoveryCodeRepository.countByAccountAndUsedAtIsNull(account);
    }

    @Override
    @Transactional(readOnly = true)
    public boolean hasRecoveryCodes(Account account) {
        return twoFactorRecoveryCodeRepository.existsByAccount(account);
    }

    @Override
    @Transactional
    public void deleteAll(Account account) {
        twoFactorRecoveryCodeRepository.deleteAllByAccount(account);
    }

    private List<String> issue(Account account) {
        Set<String> plaintextCodes = new LinkedHashSet<>();
        while (plaintextCodes.size() < RECOVERY_CODE_COUNT) {
            plaintextCodes.add(secretGeneratorService.generateRandomString(
                    RECOVERY_CODE_LENGTH, RECOVERY_CODE_CHARSET));
        }

        List<TwoFactorRecoveryCode> recoveryCodes = plaintextCodes.stream()
                .map(code -> TwoFactorRecoveryCode.builder()
                        .account(account)
                        .codeHash(secretGeneratorService.hashKeyed(code))
                        .build())
                .toList();
        twoFactorRecoveryCodeRepository.saveAll(recoveryCodes);

        return new ArrayList<>(plaintextCodes);
    }

    private static String normalize(String code) {
        if (code == null) {
            return null;
        }

        String normalized = code.replaceAll("[\\s-]", "").toUpperCase(Locale.ROOT);
        return trimToNull(normalized);
    }
}
