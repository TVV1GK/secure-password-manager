package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpConfirmRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpEnrollmentResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/2fa/totp/enrollment")
@RequiredArgsConstructor
public class TotpController {

    private final TotpService totpService;

    @PostMapping
    public ResponseEntity<TotpEnrollmentResponse> beginEnrollment() {
        return ResponseEntity.ok(totpService.beginEnrollment());
    }

    @PostMapping("/confirm")
    public ResponseEntity<TwoFactorRecoveryCodesResponse> confirmEnrollment(
            @Valid @RequestBody TotpConfirmRequest request) {
        return ResponseEntity.ok(totpService.confirmEnrollment(request.code()));
    }
}
