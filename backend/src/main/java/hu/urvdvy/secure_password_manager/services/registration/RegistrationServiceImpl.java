package hu.urvdvy.secure_password_manager.services.registration;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import org.bouncycastle.openpgp.PGPException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.nimbusds.srp6.BigIntegerUtils;
import com.nimbusds.srp6.SRP6CryptoParams;

import hu.urvdvy.secure_password_manager.dtos.registration.RegistrationRequest;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.security.PgpSignerService;
import lombok.RequiredArgsConstructor;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

@Service
@RequiredArgsConstructor
public class RegistrationServiceImpl implements RegistrationService {

    private final AccountRepository accountRepository;
    private final SRP6CryptoParams srp6CryptoParams;
    private final PgpSignerService pgpModulusSigner;
    private final ObjectMapper objectMapper;

    @Override
    public String requestSignedModulus() {
        Map<String, Object> modulusData = new LinkedHashMap<>();
        modulusData.put("modulus", BigIntegerUtils.toHex(srp6CryptoParams.N));
        modulusData.put("generator", BigIntegerUtils.toHex(srp6CryptoParams.g));
        modulusData.put("hashAlgorithm", srp6CryptoParams.H);
        modulusData.put("bits", srp6CryptoParams.N.bitLength());

        try {
            return pgpModulusSigner.signAndArmor(
                    objectMapper.writeValueAsString(modulusData), "modulus.json");
        } catch (JacksonException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "The server failed to build the modulus message.", e);
        } catch (PGPException | IOException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "The server failed to sign the modulus message.", e);
        }
    }

    @Override
    @Transactional
    public Account register(RegistrationRequest request) {
        if (accountRepository.existsByEmail(request.email())) {
            throw new ApiException(HttpStatus.CONFLICT, "Email is already registered.");
        }

        Account account = Account.builder()
                .email(request.email())
                .srpSalt(request.salt())
                .srpVerifier(request.verifier())
                .build();
        try {
            return accountRepository.saveAndFlush(account);
        } catch (DataIntegrityViolationException _) {
            throw new ApiException(HttpStatus.CONFLICT, "Email is already registered.");
        }
    }
}
