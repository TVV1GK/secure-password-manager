package hu.urvdvy.secure_password_manager.services.login;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.List;
import java.util.UUID;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.nimbusds.srp6.BigIntegerUtils;
import com.nimbusds.srp6.SRP6CryptoParams;
import com.nimbusds.srp6.SRP6Exception;
import com.nimbusds.srp6.SRP6ServerSession;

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

    private static final String SESSION_ATTR_SERVER_SESSION = "srp.login.serverSession";
    private static final String SESSION_ATTR_ACCOUNT_ID = "srp.login.accountId";
    private static final String FAKE_SALT_HASH_ALGORITHM = "HmacSHA256";

    private final AccountRepository accountRepository;
    private final SRP6CryptoParams srp6CryptoParams;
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
        UUID accountId;

        if (account != null) {
            salt = BigIntegerUtils.fromHex(account.getSrpSalt());
            verifier = BigIntegerUtils.fromHex(account.getSrpVerifier());
            accountId = account.getId();
        } else {
            salt = deterministicFakeSalt(email);
            verifier = randomFakeVerifier();
            accountId = null;
        }

        SRP6ServerSession serverSession = new SRP6ServerSession(srp6CryptoParams);
        BigInteger publicValueB = serverSession.step1(email, salt, verifier);

        HttpSession session = httpRequest.getSession(true);
        session.setAttribute(SESSION_ATTR_SERVER_SESSION, serverSession);
        session.setAttribute(SESSION_ATTR_ACCOUNT_ID, accountId);

        return new LoginInitResponse(
                BigIntegerUtils.toHex(salt),
                BigIntegerUtils.toHex(publicValueB));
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

        SRP6ServerSession serverSession = (SRP6ServerSession) session.getAttribute(SESSION_ATTR_SERVER_SESSION);
        UUID accountId = (UUID) session.getAttribute(SESSION_ATTR_ACCOUNT_ID);

        session.removeAttribute(SESSION_ATTR_SERVER_SESSION);
        session.removeAttribute(SESSION_ATTR_ACCOUNT_ID);

        if (serverSession == null || serverSession.hasTimedOut()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.sessionTimedOut"));
        }

        BigInteger clientPublicValueA = BigIntegerUtils.fromHex(request.clientPublicValue());
        BigInteger clientEvidenceM1 = BigIntegerUtils.fromHex(request.clientEvidenceMessage());
        if (clientPublicValueA == null || clientEvidenceM1 == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.invalidCredentials"));
        }

        BigInteger serverEvidenceM2;
        try {
            serverEvidenceM2 = serverSession.step2(clientPublicValueA, clientEvidenceM1);
        } catch (SRP6Exception e) {
            String message = serverSession.hasTimedOut()
                    ? ls.t("error.login.sessionTimedOut")
                    : ls.t("error.login.invalidCredentials");
            throw new ApiException(HttpStatus.BAD_REQUEST, message, e);
        }

        if (accountId == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.login.invalidCredentials"));
        }

        Account account = accountRepository.findById(accountId).orElseThrow(() -> {
            authenticatedAccountResolver.closeSession();
            return new ApiException(
                    HttpStatus.BAD_REQUEST, ls.t("error.login.invalidCredentials"));
        });

        String serverEvidenceHex = BigIntegerUtils.toHex(serverEvidenceM2);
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
        BigInteger n = srp6CryptoParams.N;
        BigInteger candidate;
        do {
            candidate = new BigInteger(n.bitLength(), secureRandom);
        } while (candidate.compareTo(n) >= 0);
        return candidate;
    }
}
