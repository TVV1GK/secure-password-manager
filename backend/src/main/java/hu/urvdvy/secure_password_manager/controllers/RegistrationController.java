package hu.urvdvy.secure_password_manager.controllers;

import hu.urvdvy.secure_password_manager.dtos.registration.RegisterRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailRequest;
import hu.urvdvy.secure_password_manager.dtos.registration.VerifyEmailResponse;
import hu.urvdvy.secure_password_manager.services.registration.RegistrationService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class RegistrationController {

    private final RegistrationService registrationService;

    @PostMapping("/register")
    public ResponseEntity<Void> register(@Valid @RequestBody RegisterRequest req) {
        registrationService.register(
                req.email(),
                req.salt(),
                req.verifier()
        );
        return ResponseEntity.status(HttpStatus.ACCEPTED).build();
    }

    @PostMapping("/verify-email")
    public ResponseEntity<VerifyEmailResponse> verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        VerifyEmailResponse response = registrationService.verifyEmail(request.token());
        return ResponseEntity.status(
                response.accountCreated() ? HttpStatus.CREATED : HttpStatus.OK
        ).body(response);
    }
}
