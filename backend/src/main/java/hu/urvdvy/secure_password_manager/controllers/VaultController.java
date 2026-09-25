package hu.urvdvy.secure_password_manager.controllers;

import java.util.UUID;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemCreateRequest;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemDeleteRequest;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemReplaceRequest;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultItemResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultResponse;
import hu.urvdvy.secure_password_manager.dtos.vault.VaultSyncResponse;
import hu.urvdvy.secure_password_manager.services.vault.VaultService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/vault")
@RequiredArgsConstructor
public class VaultController {

    private final VaultService vaultService;

    @GetMapping
    public ResponseEntity<VaultResponse> vault() {
        return ResponseEntity.ok(vaultService.fetch());
    }

    @GetMapping("/sync")
    public ResponseEntity<VaultSyncResponse> sync(@RequestParam(required = false) UUID lastEventId) {
        return ResponseEntity.ok(vaultService.sync(lastEventId));
    }

    @PostMapping("/{itemId}")
    public ResponseEntity<VaultItemResponse> create(
            @PathVariable UUID itemId,
            @Valid @RequestBody VaultItemCreateRequest request) {
        return ResponseEntity.ok(vaultService.create(itemId, request.data()));
    }

    @PutMapping("/{itemId}")
    public ResponseEntity<VaultItemResponse> replace(
            @PathVariable UUID itemId,
            @Valid @RequestBody VaultItemReplaceRequest request) {
        return ResponseEntity.ok(vaultService.replace(itemId, request.data(), request.lastEventId()));
    }

    @DeleteMapping("/{itemId}")
    public ResponseEntity<Void> delete(
            @PathVariable UUID itemId,
            @Valid @RequestBody VaultItemDeleteRequest request) {
        vaultService.delete(itemId, request.lastEventId());
        return ResponseEntity.noContent().build();
    }
}
