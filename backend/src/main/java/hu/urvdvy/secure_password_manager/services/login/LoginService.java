package hu.urvdvy.secure_password_manager.services.login;

import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import jakarta.servlet.http.HttpServletRequest;

public interface LoginService {

    LoginInitResponse initiateLogin(LoginInitRequest request, HttpServletRequest httpRequest);
}
