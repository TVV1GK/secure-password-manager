package hu.urvdvy.secure_password_manager.services.login;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.bouncycastle.util.BigIntegers;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.properties.LoginProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;
import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.configurations.security.PendingTwoFactorAuthenticationToken;
import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.exceptions.AttemptException;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import hu.urvdvy.secure_password_manager.helpers.SessionResolver;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.login.attempt.LoginAttemptService;
import hu.urvdvy.secure_password_manager.services.login.attempt.LoginAttemptState;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class LoginServiceImpl implements LoginService {

    private static final String FAKE_SALT_HASH_ALGORITHM = "HmacSHA256";

    private final AccountRepository accountRepository;
    private final SRP6GroupParameters srp6GroupParameters;
    private final SessionResolver sessionResolver;
    private final TwoFactorService twoFactorService;
    private final EmailVerificationService emailVerificationService;
    private final LocalizationService ls;
    private final SecurityProperties securityProperties;
    private final LoginProperties loginProperties;
    private final LoginAttemptService loginAttemptService;
    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    @Transactional
    public LoginInitResponse initiateLogin(String email) {
        Account account = accountRepository.findByEmail(email).orElse(null);

        BigInteger salt;
        BigInteger verifier;
        Instant expiresAt = Instant.now().plus(loginProperties.timeout());

        if (account != null) {
            salt = HexUtil.toBigInteger(account.getSrpSalt());
            verifier = HexUtil.toBigInteger(account.getSrpVerifier());
        } else {
            salt = deterministicFakeSalt(email);
            verifier = randomFakeVerifier();
        }

        SrpServerExchange exchange = new SrpServerExchange(
                email, srp6GroupParameters, verifier, account != null, expiresAt);

        HttpSession session = sessionResolver.getSession();
        session.setAttribute(SrpServerExchange.SESSION_ATTRIBUTE, exchange);

        return new LoginInitResponse(
                HexUtil.toHex(salt, SrpConfig.SALT_HEX_LENGTH),
                HexUtil.toHex(exchange.getServerPublicValue()));
    }

    @Override
    @Transactional
    public LoginCompleteResponse completeLogin(String clientPublicValueHex, String clientEvidenceHex) {
        HttpSession session = sessionResolver.getSession();

        Object exchangeAttr = (SrpServerExchange) session.getAttribute(SrpServerExchange.SESSION_ATTRIBUTE);
        if (!(exchangeAttr instanceof SrpServerExchange exchange)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.notInitiated"));
        }

        LoginAttemptState attemptState = loginAttemptService.getStateOf(exchange.getIdentity());
        Duration remaining = attemptState.cooldownRemaining();
        if (remaining != null) {
            throw new AttemptException(
                    HttpStatus.TOO_MANY_REQUESTS,
                    ls.t("error.login.cooldown", remaining),
                    0,
                    remaining);
        }

        BigInteger clientPublicValue = HexUtil.toBigInteger(clientPublicValueHex);
        BigInteger clientEvidence = HexUtil.toBigInteger(clientEvidenceHex);
        if (clientPublicValue == null || clientEvidence == null) {
            throw registerLoginAttempt(exchange.getIdentity());
        }

        BigInteger serverEvidenceM2;
        try {
            serverEvidenceM2 = exchange.complete(clientPublicValue, clientEvidence);
        } catch (CryptoException e) {
            if (exchange.hasTimedOut()) {
                session.removeAttribute(SrpServerExchange.SESSION_ATTRIBUTE);
                throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.sessionTimedOut"), e);
            }
            throw registerLoginAttempt(exchange.getIdentity());
        }

        session.removeAttribute(SrpServerExchange.SESSION_ATTRIBUTE);

        Account account = accountRepository.findByEmail(exchange.getIdentity()).orElseThrow(() -> {
            return new ApiException(
                    HttpStatus.BAD_REQUEST, ls.t("error.accountNotFound"));
        });

        loginAttemptService.reset(exchange.getIdentity());

        String serverEvidenceHex = HexUtil.toHex(serverEvidenceM2);
        AccountPrincipal principal = new AccountPrincipal(account.getId(), account.getEmail());

        TwoFactorSettingsResponse twoFactor = twoFactorService.settings(account);

        if (twoFactor.anyEnabled()) {
            String oldSessionId = session.getId();

            sessionResolver.link(new PendingTwoFactorAuthenticationToken(principal, exchange.getExpiresAt()));

            String newSessionId = session.getId();
            emailVerificationService.updateAllBySessionId(oldSessionId, newSessionId);

            return new LoginCompleteResponse(serverEvidenceHex, true, twoFactor);
        }

        emailVerificationService.deleteAllBySessionId(session.getId());

        sessionResolver.link(principal);

        return new LoginCompleteResponse(serverEvidenceHex, false, twoFactor);
    }

    private BigInteger deterministicFakeSalt(String email) {
        try {
            Mac mac = Mac.getInstance(FAKE_SALT_HASH_ALGORITHM);
            mac.init(new SecretKeySpec(
                    securityProperties.fakeSaltSecretKey().getBytes(StandardCharsets.UTF_8),
                    FAKE_SALT_HASH_ALGORITHM));
            byte[] digest = mac.doFinal(email.getBytes(StandardCharsets.UTF_8));
            return new BigInteger(1, digest);
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalArgumentException(FAKE_SALT_HASH_ALGORITHM + " algorithm is not available.", e);
        }
    }

    private BigInteger randomFakeVerifier() {
        BigInteger n = srp6GroupParameters.getN();

        return BigIntegers.createRandomInRange(BigInteger.ONE, n.subtract(BigInteger.ONE), secureRandom);
    }

    private AttemptException registerLoginAttempt(String email) {
        LoginAttemptState updatedState = loginAttemptService.registerFailure(email);
        return new AttemptException(
                HttpStatus.BAD_REQUEST,
                ls.t("error.login.invalidCredentials"),
                updatedState.triesLeft(),
                updatedState.cooldownRemaining());
    }
}
