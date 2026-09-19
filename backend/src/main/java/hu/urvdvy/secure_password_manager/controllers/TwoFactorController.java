package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.twofactor.DisableTwoFactorRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/2fa")
@RequiredArgsConstructor
public class TwoFactorController {

    private final TwoFactorService twoFactorService;

    @GetMapping
    public ResponseEntity<TwoFactorSettingsResponse> settings() {
        return ResponseEntity.ok(twoFactorService.currentSettings());
    }

    @PatchMapping
    public ResponseEntity<TwoFactorRecoveryCodesResponse> regenerateRecoveryCodes() {
        return ResponseEntity.ok(twoFactorService.regenerateRecoveryCodes());
    }

    @DeleteMapping
    public ResponseEntity<Void> disable(@Valid @RequestBody DisableTwoFactorRequest request) {
        twoFactorService.disable(request.method());
        return ResponseEntity.noContent().build();
    }
}
