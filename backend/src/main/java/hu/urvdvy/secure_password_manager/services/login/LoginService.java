package hu.urvdvy.secure_password_manager.services.login;

import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

public interface LoginService {

    LoginInitResponse initiateLogin(LoginInitRequest request, HttpServletRequest httpRequest);

    LoginCompleteResponse completeLogin(LoginCompleteRequest request,
                                        HttpServletRequest httpRequest,
                                        HttpServletResponse httpResponse);
}
