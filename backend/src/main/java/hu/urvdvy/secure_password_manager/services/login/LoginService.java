package hu.urvdvy.secure_password_manager.services.login;

import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;

public interface LoginService {

    LoginInitResponse initiateLogin(String email);

    LoginCompleteResponse completeLogin(String clientPublicValueHex, String clientEvidenceHex);
}
