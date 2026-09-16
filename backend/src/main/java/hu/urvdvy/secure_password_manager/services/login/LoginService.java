package hu.urvdvy.secure_password_manager.services.login;

import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;

public interface LoginService {

    LoginInitResponse initiateLogin(LoginInitRequest request);

    LoginCompleteResponse completeLogin(LoginCompleteRequest request);
}
