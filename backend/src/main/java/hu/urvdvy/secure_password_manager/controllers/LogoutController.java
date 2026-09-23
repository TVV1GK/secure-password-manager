package hu.urvdvy.secure_password_manager.controllers;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.configurations.security.SessionResolver;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/logout")
@RequiredArgsConstructor
public class LogoutController {

    public final SessionResolver sessionResolver;

    @DeleteMapping
    public ResponseEntity<Void> logout() {
        sessionResolver.logout();
        return ResponseEntity.noContent().build();
    }
}
