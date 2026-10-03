package hu.urvdvy.secure_password_manager.services.registration;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import org.bouncycastle.crypto.params.SRP6GroupParameters;
import org.bouncycastle.openpgp.PGPException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import hu.urvdvy.secure_password_manager.configurations.security.SrpConfig;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.helpers.HexUtil;
import hu.urvdvy.secure_password_manager.repositories.AccountRepository;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.pgp.PgpSignerService;
import lombok.RequiredArgsConstructor;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

@Service
@RequiredArgsConstructor
public class RegistrationServiceImpl implements RegistrationService {

    private final AccountRepository accountRepository;
    private final SRP6GroupParameters srp6GroupParameters;
    private final PgpSignerService pgpModulusSigner;
    private final ObjectMapper objectMapper;
    private final LocalizationService ls;

    @Override
    public String requestSignedModulus() {
        Map<String, Object> modulusData = new LinkedHashMap<>();
        modulusData.put("modulus", HexUtil.toHex(srp6GroupParameters.getN()));
        modulusData.put("generator", HexUtil.toHex(srp6GroupParameters.getG()));
        modulusData.put("hashAlgorithm", SrpConfig.HASH_ALGORITHM);
        modulusData.put("bits", srp6GroupParameters.getN().bitLength());
        modulusData.put("groupHexLength", SrpConfig.GROUP_HEX_LENGTH);
        modulusData.put("saltHexLength", SrpConfig.SALT_HEX_LENGTH);
        modulusData.put("evidenceHexLength", SrpConfig.EVIDENCE_HEX_LENGTH);

        try {
            return pgpModulusSigner.signAndArmor(
                    objectMapper.writeValueAsString(modulusData), "modulus.json");
        } catch (JacksonException | PGPException | IOException e) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, ls.t("error.unexpected"), e);
        }
    }

    @Override
    @Transactional
    public Account register(String email, String salt, String verifier) {
        if (accountRepository.existsByEmail(email)) {
            throw new ApiException(HttpStatus.CONFLICT, ls.t("error.registration.emailAlreadyRegistered"));
        }

        Account account = Account.builder()
                .email(email)
                .srpSalt(salt)
                .srpVerifier(verifier)
                .build();
        return accountRepository.save(account);
    }
}
