package hu.urvdvy.secure_password_manager.services.login.attempt;

public interface LoginAttemptService {

    LoginAttemptState getStateOf(String email);

    LoginAttemptState registerFailure(String email);

    void reset(String email);
}
