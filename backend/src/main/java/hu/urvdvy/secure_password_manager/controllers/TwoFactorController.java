package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.configurations.security.AuthenticatedAccountResolver;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRequest;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorSettingsResponse;
import hu.urvdvy.secure_password_manager.entities.Account;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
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
    public ResponseEntity<TwoFactorRecoveryCodesResponse> regenerateRecoveryCodes(
            @Valid @RequestBody TwoFactorRequest request) {
        return ResponseEntity.ok(twoFactorService.regenerateRecoveryCodes(request.type(), request.code()));
    }

    @DeleteMapping
    public ResponseEntity<Void> disableAll(
            @Valid @RequestBody TwoFactorRequest request,
            HttpServletRequest httpRequest) {
        twoFactorService.disableAll(request.type(), request.code());
        return ResponseEntity.noContent().build();
    }
}
