package hu.urvdvy.secure_password_manager.dtos.login;

import static org.apache.commons.lang3.StringUtils.lowerCase;
import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record LoginInitRequest(

        @NotNull(message = "{validation.email.required}")
        @Email(message = "{validation.email.invalidFormat}")
        @Size(max = 254, message = "{validation.email.maxSize}")
        String email
) {
    public LoginInitRequest {
        email = lowerCase(trimToNull(email));
    }
}
