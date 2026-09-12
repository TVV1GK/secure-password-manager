package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.verification.VerificationCodeRequest;
import hu.urvdvy.secure_password_manager.services.verification.email.code.EmailVerificationCodeService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/verification/email/code/{token}")
@RequiredArgsConstructor
public class EmailVerificationCodeController {

    private final EmailVerificationCodeService emailVerificationCodeService;

    @PostMapping
    public ResponseEntity<Void> requestCode(@PathVariable String token) {
        emailVerificationCodeService.requestCode(token);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/verify")
    public ResponseEntity<Void> validateCode(@PathVariable String token,
            @Valid @RequestBody VerificationCodeRequest request) {
        emailVerificationCodeService.validateCode(token, request.code());
        return ResponseEntity.ok().build();
    }
}
