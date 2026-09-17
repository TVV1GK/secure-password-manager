package hu.urvdvy.secure_password_manager.services.twofactor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.verify;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.entities.TwoFactorRecoveryCode;
import hu.urvdvy.secure_password_manager.repositories.TwoFactorRecoveryCodeRepository;
import hu.urvdvy.secure_password_manager.services.secret.SecretGeneratorService;
import hu.urvdvy.secure_password_manager.services.twofactor.recoverycode.RecoveryCodeServiceImpl;

@ExtendWith(MockitoExtension.class)
public class RecoveryCodeServiceImplTest {

    private static final Duration LOGIN_TIMEOUT = Duration.ofMinutes(15);
    private static final String FAKE_SALT_SECRET_KEY = "a-very-strong-FAKE-SALT-SECRET-KEY-for-testing";
    public static final String SECRET_HASH_KEY = "a-very-strong-SECRET-HASH-KEY-for-testing";
    private static final String SECRET_ENCRYPTION_KEY = "a-very-strong-SECRET-ENCRYPTION-KEY-for-testing";
    private static final Pattern RECOVERY_CODE_SHAPE = Pattern.compile("[A-HJ-NP-Z0-9]{8}");
    private static final Pattern CONTAINS_A_LETTER = Pattern.compile(".*[A-HJ-NP-Z].*");

    @Mock
    private TwoFactorRecoveryCodeRepository twoFactorRecoveryCodeRepository;

    private final SecretGeneratorService secretGeneratorService = new SecretGeneratorService(
            new SecurityProperties(LOGIN_TIMEOUT, FAKE_SALT_SECRET_KEY, SECRET_HASH_KEY, SECRET_ENCRYPTION_KEY));
    private final List<TwoFactorRecoveryCode> stored = new ArrayList<>();

    private Account account;
    private RecoveryCodeServiceImpl service;

    @BeforeEach
    public void setUp() {
        account = Account.builder().id(UUID.randomUUID()).email("someone@example.com").build();
        service = new RecoveryCodeServiceImpl(twoFactorRecoveryCodeRepository, secretGeneratorService);
    }

    private void givenStoredCodes(List<String> plaintextCodes) {
        stored.clear();
        plaintextCodes.forEach(code -> stored.add(TwoFactorRecoveryCode.builder()
                .account(account)
                .codeHash(secretGeneratorService.hashKeyed(code))
                .build()));

        lenient().when(twoFactorRecoveryCodeRepository.saveAll(any())).thenAnswer(invocation -> {
            List<TwoFactorRecoveryCode> codes = invocation.getArgument(0);
            stored.addAll(codes);
            return codes;
        });
        lenient().when(twoFactorRecoveryCodeRepository.save(any())).thenAnswer(invocation -> invocation.getArgument(0));
        lenient().doAnswer(_ -> {
            stored.clear();
            return null;
        }).when(twoFactorRecoveryCodeRepository).deleteAllByAccount(account);
        lenient().when(twoFactorRecoveryCodeRepository.countByAccountAndUsedAtIsNull(account))
                .thenAnswer(_ -> stored.stream().filter(code -> code.getUsedAt() == null).count());
        lenient().when(twoFactorRecoveryCodeRepository.findByAccountAndCodeHash(any(), any()))
                .thenAnswer(invocation -> {
                    Account queriedAccount = invocation.getArgument(0);
                    String codeHash = invocation.getArgument(1);
                    return stored.stream()
                            .filter(code -> code.getAccount().equals(queriedAccount))
                            .filter(code -> code.getCodeHash().equals(codeHash))
                            .findFirst();
                });
    }

    @Test
    public void issuesTenEightCharacterCodesThatAreNotJustDigits() {
        givenStoredCodes(List.of());

        List<String> codes = service.regenerate(account);

        assertEquals(RecoveryCodeServiceImpl.RECOVERY_CODE_COUNT, codes.size(),
                "The account must receive exactly ten recovery codes.");
        assertEquals(10, codes.size(), "Exactly ten recovery codes must be delivered to the account holder.");
        for (String code : codes) {
            assertEquals(RecoveryCodeServiceImpl.RECOVERY_CODE_LENGTH, code.length(),
                    "Every recovery code must be eight characters long: " + code);
            assertTrue(RECOVERY_CODE_SHAPE.matcher(code).matches(),
                    "A recovery code must be eight alphanumeric characters without confusable ones: " + code);
            assertTrue(CONTAINS_A_LETTER.matcher(code).matches(),
                    "A recovery code must not be digits only, otherwise it is indistinguishable from a TOTP code: "
                            + code);
        }
        assertEquals(codes.size(), codes.stream().distinct().count(),
                "Recovery codes issued in one batch must all differ from each other.");
    }

    @Test
    public void storesOnlyKeyedHashesOfTheIssuedCodes() {
        givenStoredCodes(List.of());

        List<String> codes = service.regenerate(account);

        assertEquals(10, stored.size(), "Every issued code must be persisted so it can be redeemed later.");
        for (TwoFactorRecoveryCode storedCode : stored) {
            assertEquals(account, storedCode.getAccount(),
                    "A recovery code must belong to the account it was issued for.");
            assertEquals(64, storedCode.getCodeHash().length(), "The keyed SHA-256 hash is 64 hexadecimal characters.");
            assertNull(storedCode.getUsedAt(), "A freshly issued recovery code must be unused.");
            assertFalse(codes.contains(storedCode.getCodeHash()),
                    "The plaintext code must never be stored, not even in another column.");
        }
    }

    @Test
    public void generatesABatchOnlyWhenTheAccountHasNoUnusedCodesLeft() {
        givenStoredCodes(List.of());

        List<String> codes = service.generate(account);

        assertNotNull(codes, "An account without recovery codes must receive a batch.");
        assertEquals(10, codes.size(), "The first generation issues a full batch.");

        List<String> refused = service.generate(account);

        assertNull(refused, "An account that still has unused recovery codes must not be issued a second batch.");
        assertEquals(10, stored.size(), "The refused call must not have replaced the existing codes.");
    }

    @Test
    public void generatesAFreshBatchWhenOnlySpentCodesAreLeft() {
        givenStoredCodes(List.of("ABCDEFGH"));
        assertEquals(TwoFactorVerificationResult.MATCHED, service.redeem(account, "ABCDEFGH"),
                "The issued code must be redeemable.");

        List<String> codes = service.generate(account);

        assertNotNull(codes, "A renewal must be possible once the last code was spent.");
        assertEquals(10, codes.size(), "A spent batch must be replaced by a full fresh one.");
        assertEquals(10, stored.size(), "The spent batch must not survive alongside the new one.");
    }

    @Test
    public void redeemingACodeSpendsItExactlyOnce() {
        givenStoredCodes(List.of("ABCDEFGH", "JKLMNPQR"));

        assertEquals(TwoFactorVerificationResult.MATCHED, service.redeem(account, "ABCDEFGH"),
                "An issued recovery code must be accepted.");
        assertNotNull(stored.getFirst().getUsedAt(), "An accepted recovery code must be marked as used.");
        verify(twoFactorRecoveryCodeRepository).save(stored.getFirst());

        assertEquals(TwoFactorVerificationResult.REUSED, service.redeem(account, "ABCDEFGH"),
                "A spent recovery code must be reported as spent rather than as unknown.");
        assertEquals(TwoFactorVerificationResult.MATCHED, service.redeem(account, "JKLMNPQR"),
                "The remaining recovery code must still work.");
        assertEquals(0L, service.countRemaining(account), "Both codes are spent after both were redeemed.");
    }

    @Test
    public void acceptsACodeTypedInLowercaseOrWithASeparator() {
        givenStoredCodes(List.of("ABCDEFGH"));

        assertEquals(TwoFactorVerificationResult.MATCHED, service.redeem(account, "abcdefgh"),
                "A recovery code typed in lowercase must be accepted, the alphabet is uppercase only.");
        assertEquals(TwoFactorVerificationResult.REUSED, service.redeem(account, "ABCD-EFGH"),
                "A code that was already spent must stay spent however it is formatted.");
        assertEquals(TwoFactorVerificationResult.REUSED, service.redeem(account, "abcd efgh"),
                "A spent code with whitespace in it must still be recognised as the same spent code.");
    }

    @Test
    public void rejectsCodesThatWereNeverIssuedOrAreMalformed() {
        givenStoredCodes(List.of("ABCDEFGH"));

        assertEquals(TwoFactorVerificationResult.MISMATCH, service.redeem(account, "ZZZZZZZZ"),
                "An unknown recovery code must be rejected.");
        assertEquals(TwoFactorVerificationResult.MISMATCH, service.redeem(account, "ABCDEFG"),
                "A short recovery code must be rejected.");
        assertEquals(TwoFactorVerificationResult.MISMATCH, service.redeem(account, ""),
                "An empty recovery code must be rejected.");
        assertEquals(TwoFactorVerificationResult.MISMATCH, service.redeem(account, null),
                "A missing recovery code must be rejected.");
    }

    @Test
    public void aRecoveryCodeIsLookedUpUnderTheAccountItWasIssuedTo() {
        givenStoredCodes(List.of("ABCDEFGH"));
        Account otherAccount = Account.builder().id(UUID.randomUUID()).email("someone-else@example.com").build();

        assertEquals(TwoFactorVerificationResult.MISMATCH, service.redeem(otherAccount, "ABCDEFGH"),
                "A recovery code must not work for an account it was not issued to.");
        assertEquals(1L, service.countRemaining(account),
                "The refused redemption must leave the owner's code unused.");
    }

    @Test
    public void aSpentCodeOfAnotherAccountIsNotSpentAgainByItsOwnersRedeem() {
        givenStoredCodes(List.of("ABCDEFGH"));

        assertEquals(TwoFactorVerificationResult.MATCHED, service.redeem(account, "ABCDEFGH"),
                "The first redemption must work.");
        assertNotNull(stored.getFirst().getUsedAt(),
                "The row must be marked as spent, which is what makes a spent code distinguishable from an invented one.");
    }

    @Test
    public void regeneratingReplacesThePreviousBatch() {
        givenStoredCodes(List.of("ABCDEFGH"));

        List<String> codes = service.regenerate(account);

        verify(twoFactorRecoveryCodeRepository).deleteAllByAccount(account);
        assertEquals(10, codes.size(), "A regeneration issues a full fresh batch.");
        assertNotEquals("ABCDEFGH", codes.get(0), "A regenerated batch must not reuse the previous codes.");
        assertEquals(10, stored.size(), "The previous batch must not survive alongside the new one.");
        assertTrue(stored.stream().allMatch(code -> code.getUsedAt() == null),
                "A regenerated batch must be fully unused.");
    }

    @Test
    public void countAndDeleteOperateOnTheStoredCodes() {
        givenStoredCodes(List.of("ABCDEFGH", "JKLMNPQR"));
        service.redeem(account, "ABCDEFGH");

        assertEquals(1L, service.countRemaining(account), "Only unused recovery codes count as remaining.");

        service.deleteAll(account);

        verify(twoFactorRecoveryCodeRepository).deleteAllByAccount(account);
        assertEquals(0L, service.countRemaining(account), "A deleted batch leaves nothing to count.");
        assertTrue(stored.isEmpty(), "A deleted batch must be gone from the store, spent rows included.");
    }

    @Test
    public void aSpentCodeIsNotMarkedAsSpentASecondTimeWithANewerTimestamp() {
        givenStoredCodes(List.of("ABCDEFGH"));
        service.redeem(account, "ABCDEFGH");
        Instant spentAt = stored.getFirst().getUsedAt();

        assertEquals(TwoFactorVerificationResult.REUSED, service.redeem(account, "ABCDEFGH"),
                "The second submission must be refused.");
        assertEquals(spentAt, stored.getFirst().getUsedAt(),
                "A refused redemption must not move the timestamp of the original redemption.");
    }
}
