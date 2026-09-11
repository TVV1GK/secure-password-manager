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

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.nimbusds.srp6.BigIntegerUtils;
import com.nimbusds.srp6.SRP6CryptoParams;
import com.nimbusds.srp6.SRP6Exception;
import com.nimbusds.srp6.SRP6ServerSession;

import hu.urvdvy.secure_password_manager.configurations.security.AccountPrincipal;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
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
    private final SecurityContextRepository securityContextRepository;
    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${spm.security.fake-salt-secret-key}")
    private String fakeSaltSecretKey;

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
            throw new ApiException(HttpStatus.BAD_REQUEST, "No login session found.");
        }

        SRP6ServerSession serverSession = (SRP6ServerSession) session.getAttribute(SESSION_ATTR_SERVER_SESSION);
        UUID accountId = (UUID) session.getAttribute(SESSION_ATTR_ACCOUNT_ID);

        session.removeAttribute(SESSION_ATTR_SERVER_SESSION);
        session.removeAttribute(SESSION_ATTR_ACCOUNT_ID);

        if (serverSession == null || serverSession.hasTimedOut()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Login session has timed out or is invalid.");
        }

        BigInteger clientPublicValueA = BigIntegerUtils.fromHex(request.clientPublicValue());
        BigInteger clientEvidenceM1 = BigIntegerUtils.fromHex(request.clientEvidenceMessage());
        if (clientPublicValueA == null || clientEvidenceM1 == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid credentials.");
        }

        BigInteger serverEvidenceM2;
        try {
            serverEvidenceM2 = serverSession.step2(clientPublicValueA, clientEvidenceM1);
        } catch (SRP6Exception e) {
            if (serverSession.hasTimedOut()) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Login session has timed out or is invalid.");
            } else {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid credentials.");
            }
        }

        if (accountId == null) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid credentials.");
        }

        Account account = accountRepository.findById(accountId).orElseThrow(() -> new ApiException(
                HttpStatus.BAD_REQUEST, "Invalid credentials."));
        authenticate(account, httpRequest, httpResponse);

        return new LoginCompleteResponse(BigIntegerUtils.toHex(serverEvidenceM2));
    }

    private void authenticate(Account account, HttpServletRequest request, HttpServletResponse response) {
        AccountPrincipal principal = new AccountPrincipal(account.getId(), account.getEmail());
        Authentication authentication = new PreAuthenticatedAuthenticationToken(principal, null, List.of());

        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(authentication);
        SecurityContextHolder.setContext(context);

        request.changeSessionId();
        securityContextRepository.saveContext(context, request, response);
    }

    private BigInteger deterministicFakeSalt(String email) {
        try {
            Mac mac = Mac.getInstance(FAKE_SALT_HASH_ALGORITHM);
            mac.init(new SecretKeySpec(fakeSaltSecretKey.getBytes(StandardCharsets.UTF_8), FAKE_SALT_HASH_ALGORITHM));
            byte[] digest = mac.doFinal(email.getBytes(StandardCharsets.UTF_8));
            return new BigInteger(1, digest);
        } catch (NoSuchAlgorithmException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR,
                    FAKE_SALT_HASH_ALGORITHM + " algorithm not available.", e);
        } catch (InvalidKeyException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Unable to derive deterministic salt.", e);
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
