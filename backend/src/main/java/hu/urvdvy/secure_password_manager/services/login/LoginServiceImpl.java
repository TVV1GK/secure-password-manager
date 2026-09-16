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
import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedSessionLinker;
import hu.urvdvy.secure_password_manager.configurations.security.PendingTwoFactorAuthenticationFilter;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.PendingTwoFactorAuthentication;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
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
    private final AuthenticatedSessionLinker authenticatedSessionLinker;
    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final TwoFactorService twoFactorService;
    private final LocalizationService ls;
    private final SecurityProperties securityProperties;
    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    @Transactional(readOnly = true)
    public LoginInitResponse initiateLogin(LoginInitRequest request, HttpServletRequest httpRequest) {
        String email = request.email();
        Account account = accountRepository.findByEmail(email).orElse(null);

        BigInteger salt;
        BigInteger verifier;
        Instant expiresAt = Instant.now().plus(securityProperties.loginTimeout());

        if (account != null) {
            salt = HexUtil.fromHex(account.getSrpSalt());
            verifier = HexUtil.fromHex(account.getSrpVerifier());
        } else {
            salt = deterministicFakeSalt(email);
            verifier = randomFakeVerifier();
        }

        SrpServerExchange exchange = new SrpServerExchange(
                srp6GroupParameters, verifier, account != null, expiresAt);

        HttpSession session = httpRequest.getSession(true);
        session.setAttribute(SESSION_ATTR_SERVER_EXCHANGE, exchange);
        session.setAttribute(SESSION_ATTR_EMAIL, email);

        return new LoginInitResponse(
                HexUtil.toHex(salt),
                HexUtil.toHex(exchange.getServerPublicValue()));
    }

    @Override
    @Transactional
    public LoginCompleteResponse completeLogin(
            LoginCompleteRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse) {
        HttpSession session = httpRequest.getSession(false);
        if (session == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.noSessionFound"));
        }

        SrpServerExchange exchange = (SrpServerExchange) session.getAttribute(SESSION_ATTR_SERVER_EXCHANGE);
        String email = (String) session.getAttribute(SESSION_ATTR_EMAIL);

        if (exchange == null || email == null) {
            authenticatedAccountResolver.closeSession();
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.noSessionFound"));
        }

        BigInteger clientPublicValue = HexUtil.fromHex(request.clientPublicValue());
        BigInteger clientEvidence = HexUtil.fromHex(request.clientEvidenceMessage());
        if (clientPublicValue == null || clientEvidence == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.invalidCredentials"));
        }

        BigInteger serverEvidenceM2;
        try {
            serverEvidenceM2 = exchange.complete(clientPublicValue, clientEvidence);
        } catch (CryptoException e) {
            String message;
            if (exchange.hasTimedOut()) {
                authenticatedAccountResolver.closeSession();
                message = ls.t("error.login.sessionTimedOut");
            } else {
                message = ls.t("error.login.invalidCredentials");
            }
            throw new ApiException(HttpStatus.BAD_REQUEST, message, e);
        }

        session.removeAttribute(SESSION_ATTR_SERVER_EXCHANGE);
        session.removeAttribute(SESSION_ATTR_EMAIL);

        Account account = accountRepository.findByEmail(email).orElseThrow(() -> {
            authenticatedAccountResolver.closeSession();
            return new ApiException(
                    HttpStatus.BAD_REQUEST, ls.t("error.login.invalidCredentials"));
        });

        String serverEvidenceHex = HexUtil.toHex(serverEvidenceM2);
        AccountPrincipal principal = new AccountPrincipal(account.getId(), account.getEmail());

        TwoFactorSettingsResponse twoFactor = twoFactorService.settings(account);

        if (twoFactor.anyEnabled()) {
            awaitTwoFactor(principal, serverEvidenceHex, httpRequest, httpResponse, session);
            return new LoginCompleteResponse(null, true, twoFactor);
        }

        authenticatedSessionLinker.link(principal, httpRequest, httpResponse);

        return new LoginCompleteResponse(serverEvidenceHex, false, twoFactor);
    }

    private void awaitTwoFactor(
            AccountPrincipal principal,
            String serverEvidenceHex,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse,
            HttpSession session) {
        session.setAttribute(
                PendingTwoFactorAuthentication.SESSION_ATTRIBUTE,
                new PendingTwoFactorAuthentication(principal, serverEvidenceHex));

        List<GrantedAuthority> authorities = List.of(
                new SimpleGrantedAuthority(PendingTwoFactorAuthenticationFilter.TWO_FACTOR_PENDING_AUTHORITY));
        authenticatedSessionLinker.link(principal, httpRequest, httpResponse, authorities);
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
