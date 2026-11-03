package hu.urvdvy.secure_password_manager.dtos.registration;

import static org.apache.commons.lang3.StringUtils.lowerCase;
import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record RegistrationRequest(

        @NotNull(message = "{validation.email.required}")
        @Email(message = "{validation.email.invalidFormat}")
        @Size(max = 254, message = "{validation.email.maxSize}")
        String email,

        @NotNull(message = "{validation.salt.required}")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "{validation.salt.invalidFormat}")
        @Size(max = 64, min = 64, message = "{validation.salt.exactSize}")
        String salt,

        @NotNull(message = "{validation.verifier.required}")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "{validation.verifier.invalidFormat}")
        @Size(max = 512, min = 512, message = "{validation.verifier.exactSize}")
        String verifier
) {
    public RegistrationRequest {
        email = lowerCase(trimToNull(email));
        salt = trimToNull(salt);
        verifier = trimToNull(verifier);
    }
}
