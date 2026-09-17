package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/2fa")
@RequiredArgsConstructor
public class TwoFactorController {

    private final AuthenticatedAccountResolver authenticatedAccountResolver;
    private final TwoFactorService twoFactorService;

    @GetMapping
    public ResponseEntity<TwoFactorSettingsResponse> settings() {
        Account account = authenticatedAccountResolver.require();
        return ResponseEntity.ok(twoFactorService.settings(account));
    }

    @PatchMapping
    public ResponseEntity<TwoFactorRecoveryCodesResponse> regenerateRecoveryCodes() {
        return ResponseEntity.ok(twoFactorService.regenerateRecoveryCodes());
    }

    @DeleteMapping
    public ResponseEntity<Void> disableAll() {
        twoFactorService.disableAll();
        return ResponseEntity.noContent().build();
    }
}
