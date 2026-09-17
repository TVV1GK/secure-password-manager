package hu.urvdvy.secure_password_manager.services.secret;

public interface SecretCipherService {

    String encrypt(String plaintext, String associatedData);

    String decrypt(String ciphertext, String associatedData);
}
