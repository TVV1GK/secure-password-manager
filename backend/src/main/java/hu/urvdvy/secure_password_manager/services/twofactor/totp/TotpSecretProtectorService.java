package hu.urvdvy.secure_password_manager.services.twofactor.totp;

import java.util.Objects;

import org.springframework.stereotype.Service;

import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.secret.SecretCipherService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class TotpSecretProtectorService {

    private final SecretCipherService secretCipherService;

    public String protect(Account account, String plaintextSecret) {
        return secretCipherService.encrypt(plaintextSecret, contextOf(account));
    }

    public String reveal(Account account, String storedSecret) {
        return secretCipherService.decrypt(storedSecret, contextOf(account));
    }

    private static String contextOf(Account account) {
        Objects.requireNonNull(account, "The account the secret belongs to must not be null.");

        return account.getId().toString();
    }
}
