package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.registration.RegistrationRequest;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationPurpose;
import hu.urvdvy.secure_password_manager.services.emailverification.EmailVerificationService;
import hu.urvdvy.secure_password_manager.services.registration.RegistrationService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/register")
@RequiredArgsConstructor
public class RegistrationController {

    private final RegistrationService registrationService;
    private final EmailVerificationService emailVerificationService;

    @GetMapping(value = "/modulus", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> requestModulus() {
        return ResponseEntity.ok(registrationService.requestSignedModulus());
    }

    @PostMapping
    public ResponseEntity<Void> register(
            @Valid @RequestBody RegistrationRequest request,
            HttpServletRequest httpRequest) {
        httpRequest.getSession(true);
        emailVerificationService.require(request.email(), EmailVerificationPurpose.REGISTRATION);
        registrationService.register(request.email(), request.salt(), request.verifier());
        return ResponseEntity.status(HttpStatus.CREATED).build();
    }
}
