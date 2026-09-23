package hu.urvdvy.secure_password_manager.services.secret;

public interface SecretGeneratorService {

    String generateEncodedSecret(int byteCount);

    byte[] generateRandomBytes(int byteCount);

    String generateRandomString(int length, String charset);

    String hash(String value);

    String hashKeyed(String value);

    boolean hashMatches(String value, String expectedHash);

    boolean hashKeyedMatches(String value, String expectedHash);
}
