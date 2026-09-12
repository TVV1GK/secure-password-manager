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
import hu.urvdvy.secure_password_manager.entities.EmailVerificationCodeProperties;
import hu.urvdvy.secure_password_manager.services.registration.RegistrationService;
import hu.urvdvy.secure_password_manager.services.verification.HumanVerifierService;
import hu.urvdvy.secure_password_manager.services.verification.email.code.EmailVerificationCodeRequest;
import hu.urvdvy.secure_password_manager.services.verification.email.code.EmailVerificationCodeService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/register")
@RequiredArgsConstructor
public class RegistrationController {

    private static final String ACCESS_KEY = "registration";

    private final RegistrationService registrationService;
    private final HumanVerifierService humanVerifierService;
    private final EmailVerificationCodeService emailVerificationCodeService;

    @GetMapping(value = "/modulus", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> requestModulus() {
        return ResponseEntity.ok(registrationService.requestSignedModulus());
    }

    @PostMapping
    public ResponseEntity<Void> register(
            @Valid @RequestBody RegistrationRequest request,
            HttpServletRequest httpRequest) {
        EmailVerificationCodeRequest emailVerificationCodeRequest = new EmailVerificationCodeRequest(
                emailVerificationCodeService,
                EmailVerificationCodeProperties.builder()
                        .email(request.email())
                        .build());
        humanVerifierService.requireVerified(httpRequest, ACCESS_KEY, emailVerificationCodeRequest);

        registrationService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).build();
    }
}
