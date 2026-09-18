package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.emailverification.EmailVerificationCodeRequest;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/email-verification/{token}")
@RequiredArgsConstructor
public class EmailVerificationController {

    private final EmailVerificationService emailVerificationService;

    @PostMapping("/request-code")
    public ResponseEntity<Void> requestCode(@PathVariable String token) {
        emailVerificationService.requestCode(token);
        return ResponseEntity.ok().build();
    }

    @PostMapping("/verify")
    public ResponseEntity<Void> verify(@PathVariable String token,
            @Valid @RequestBody EmailVerificationCodeRequest request) {
        emailVerificationService.verify(token, request.code());
        return ResponseEntity.ok().build();
    }
}
