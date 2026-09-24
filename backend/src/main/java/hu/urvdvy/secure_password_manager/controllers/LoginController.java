package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginCompleteResponse;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitRequest;
import hu.urvdvy.secure_password_manager.dtos.login.LoginInitResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorChallengeRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRequest;
import hu.urvdvy.secure_password_manager.services.login.LoginService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/login")
@RequiredArgsConstructor
public class LoginController {

    private final LoginService loginService;
    private final TwoFactorService twoFactorService;

    @PostMapping("/init")
    public ResponseEntity<LoginInitResponse> initiateLogin(
            @Valid @RequestBody LoginInitRequest request) {
        return ResponseEntity.ok(loginService.initiateLogin(request.email()));
    }

    @PostMapping("/complete")
    public ResponseEntity<LoginCompleteResponse> completeLogin(
            @Valid @RequestBody LoginCompleteRequest request) {
        return ResponseEntity.ok(
                loginService.completeLogin(request.clientPublicValue(), request.clientEvidenceMessage()));
    }

    @PostMapping("/2fa")
    public ResponseEntity<Void> verifyPendingLogin(
            @Valid @RequestBody TwoFactorRequest request) {
        twoFactorService.verifyPendingLogin(request.method(), request.code());
        return ResponseEntity.ok().build();
    }

    @PostMapping("/2fa/challenge")
    public ResponseEntity<Object> sendSecondFactorChallenge(
            @Valid @RequestBody TwoFactorChallengeRequest request) {
        return ResponseEntity.ok(twoFactorService.sendChallenge(request.method()));
    }
}
