package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.twofactor.TotpEnrollmentResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRecoveryCodesResponse;
import hu.urvdvy.secure_password_manager.dtos.twofactor.TwoFactorRequest;
import hu.urvdvy.secure_password_manager.exceptions.ApiException;
import hu.urvdvy.secure_password_manager.services.localization.LocalizationService;
import hu.urvdvy.secure_password_manager.services.twofactor.TwoFactorType;
import hu.urvdvy.secure_password_manager.services.twofactor.totp.TotpService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth/2fa/totp/enrollment")
@RequiredArgsConstructor
public class TotpController {

    private final TotpService totpService;
    private final LocalizationService ls;

    private final TwoFactorType twoFactorType = TwoFactorType.TOTP;

    @PostMapping
    public ResponseEntity<TotpEnrollmentResponse> beginEnrollment(HttpServletRequest httpRequest) {
        return ResponseEntity.ok(totpService.beginEnrollment(httpRequest));
    }

    @PostMapping("/confirm")
    public ResponseEntity<TwoFactorRecoveryCodesResponse> confirmEnrollment(
            @Valid @RequestBody TwoFactorRequest request,
            HttpServletRequest httpRequest) {
        TwoFactorType type = TwoFactorType.fromValue(request.type());
        if (type != twoFactorType) {
            throw new ApiException(HttpStatus.BAD_REQUEST, ls.t("error.twoFactor.wrongType"));
        }
        return ResponseEntity.ok(totpService.confirmEnrollment(request.code(), httpRequest));
    }
}
