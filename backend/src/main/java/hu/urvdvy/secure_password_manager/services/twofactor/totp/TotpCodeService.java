package hu.urvdvy.secure_password_manager.services.twofactor.totp;

public interface TotpCodeService {

    public static final int TIME_STEP = 30;
    public static final int DIGITS = 6;
    public static final int WINDOW = 1;

    TotpEnrollment generateEnrollment(String email);

    boolean verify(String secret, String code);
}
