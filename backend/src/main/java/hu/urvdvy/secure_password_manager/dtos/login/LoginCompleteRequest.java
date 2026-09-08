package hu.urvdvy.secure_password_manager.dtos.login;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record LoginCompleteRequest(

        @NotNull(message = "Client public value is required.")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "Client public value must be a hexadecimal string.")
        @Size(max = 512, message = "Client public value must be at most 512 characters long.")
        String clientPublicValue,

        @NotNull(message = "Client evidence message is required.")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "Client evidence message must be a hexadecimal string.")
        @Size(max = 64, min = 64, message = "Client evidence message must be 64 characters long.")
        String clientEvidenceMessage
) {
    public LoginCompleteRequest {
        clientPublicValue = trimToNull(clientPublicValue);
        clientEvidenceMessage = trimToNull(clientEvidenceMessage);
    }
}
