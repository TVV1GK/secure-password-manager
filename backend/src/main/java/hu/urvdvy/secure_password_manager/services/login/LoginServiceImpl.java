package hu.urvdvy.secure_password_manager.services.login;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.List;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.bouncycastle.util.BigIntegers;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.properties.SecurityProperties;
import hu.urvdvy.secure_password_manager.configurations.properties.SessionProperties;
import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.configurations.security.PendingTwoFactorAuthenticationFilter;
import hu.urvdvy.secure_password_manager.configurations.security.SessionResolver;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.PendingTwoFactorAuthentication;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import jakarta.servlet.http.HttpSession;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class LoginServiceImpl implements LoginService {

    private static final String SESSION_ATTR_SERVER_EXCHANGE = "srp.login.serverExchange";
    private static final String SESSION_ATTR_EMAIL = "srp.login.email";
    private static final String FAKE_SALT_HASH_ALGORITHM = "HmacSHA256";

    private final AccountRepository accountRepository;
    private final SRP6GroupParameters srp6GroupParameters;
    private final SessionResolver sessionResolver;
    private final TwoFactorService twoFactorService;
    private final EmailVerificationService emailVerificationService;
    private final LocalizationService ls;
    private final SecurityProperties securityProperties;
    private final SessionProperties sessionProperties;
    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    @Transactional
    public LoginInitResponse initiateLogin(String email) {
        Account account = accountRepository.findByEmail(email).orElse(null);

        BigInteger salt;
        BigInteger verifier;
        Instant expiresAt = Instant.now().plus(sessionProperties.loginTimeout());

        if (account != null) {
            salt = HexUtil.fromHex(account.getSrpSalt());
            verifier = HexUtil.fromHex(account.getSrpVerifier());
        } else {
            salt = deterministicFakeSalt(email);
            verifier = randomFakeVerifier();
        }

        SrpServerExchange exchange = new SrpServerExchange(
                srp6GroupParameters, verifier, account != null, expiresAt);

        HttpSession session = sessionResolver.getRequest().getSession(true);
        session.setAttribute(SESSION_ATTR_SERVER_EXCHANGE, exchange);
        session.setAttribute(SESSION_ATTR_EMAIL, email);

        return new LoginInitResponse(
                HexUtil.toHex(salt),
                HexUtil.toHex(exchange.getServerPublicValue()));
    }

    @Override
    @Transactional
    public LoginCompleteResponse completeLogin(String clientPublicValueHex, String clientEvidenceHex) {
        HttpSession session = sessionResolver.requireSession();

        Object exchangeAttr = (SrpServerExchange) session.getAttribute(SESSION_ATTR_SERVER_EXCHANGE);
        Object emailAttr = (String) session.getAttribute(SESSION_ATTR_EMAIL);
        if (!(exchangeAttr instanceof SrpServerExchange exchange) || !(emailAttr instanceof String email)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.notInitiated"));
        }

        BigInteger clientPublicValue = HexUtil.fromHex(clientPublicValueHex);
        BigInteger clientEvidence = HexUtil.fromHex(clientEvidenceHex);
        if (clientPublicValue == null || clientEvidence == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.invalidCredentials"));
        }

        BigInteger serverEvidenceM2;
        try {
            serverEvidenceM2 = exchange.complete(clientPublicValue, clientEvidence);
        } catch (CryptoException e) {
            String message;
            if (exchange.hasTimedOut()) {
                session.removeAttribute(SESSION_ATTR_SERVER_EXCHANGE);
                session.removeAttribute(SESSION_ATTR_EMAIL);
                message = ls.t("error.login.sessionTimedOut");
            } else {
                message = ls.t("error.login.invalidCredentials");
            }
            throw new ApiException(HttpStatus.BAD_REQUEST, message, e);
        }

        session.removeAttribute(SESSION_ATTR_SERVER_EXCHANGE);
        session.removeAttribute(SESSION_ATTR_EMAIL);

        Account account = accountRepository.findByEmail(email).orElseThrow(() -> {
            return new ApiException(
                    HttpStatus.BAD_REQUEST, ls.t("error.accountNotFound"));
        });

        String serverEvidenceHex = HexUtil.toHex(serverEvidenceM2);
        AccountPrincipal principal = new AccountPrincipal(account.getId(), account.getEmail());

        TwoFactorSettingsResponse twoFactor = twoFactorService.settings(account);

        if (twoFactor.anyEnabled()) {
            String oldSessionId = session.getId();

            awaitTwoFactor(principal, session);

            String newSessionId = sessionResolver.requireSession().getId();
            emailVerificationService.updateAllBySessionId(oldSessionId, newSessionId);

            return new LoginCompleteResponse(serverEvidenceHex, true, twoFactor);
        }

        emailVerificationService.deleteAllBySessionId(session.getId());

        sessionResolver.link(principal);

        return new LoginCompleteResponse(serverEvidenceHex, false, twoFactor);
    }

    private void awaitTwoFactor(
            AccountPrincipal principal,
            HttpSession session) {
        session.setAttribute(
                PendingTwoFactorAuthentication.SESSION_ATTRIBUTE,
                new PendingTwoFactorAuthentication(principal));

        List<GrantedAuthority> authorities = List.of(
                new SimpleGrantedAuthority(PendingTwoFactorAuthenticationFilter.TWO_FACTOR_PENDING_AUTHORITY));
        sessionResolver.link(principal, authorities);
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
}
