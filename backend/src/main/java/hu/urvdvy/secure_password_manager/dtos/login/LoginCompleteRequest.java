package hu.urvdvy.secure_password_manager.dtos.login;

import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record LoginCompleteRequest(

        @NotNull(message = "{validation.clientPublicValue.required}")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "{validation.clientPublicValue.invalidFormat}")
        @Size(max = 512, message = "{validation.clientPublicValue.maxSize}")
        String clientPublicValue,

        @NotNull(message = "{validation.clientEvidenceMessage.required}")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "{validation.clientEvidenceMessage.invalidFormat}")
        @Size(max = 64, min = 64, message = "{validation.clientEvidenceMessage.exactSize}")
        String clientEvidenceMessage
) {
    public LoginCompleteRequest {
        clientPublicValue = trimToNull(clientPublicValue);
        clientEvidenceMessage = trimToNull(clientEvidenceMessage);
    }
}
