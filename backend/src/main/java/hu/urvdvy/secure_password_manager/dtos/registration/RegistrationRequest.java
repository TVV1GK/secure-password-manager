package hu.urvdvy.secure_password_manager.dtos.registration;

import static org.apache.commons.lang3.StringUtils.lowerCase;
import static org.apache.commons.lang3.StringUtils.trimToNull;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegistrationRequest(

        @NotNull(message = "Email is required.")
        @Email(message = "Invalid email format.")
        @Size(max = 254, message = "Email must be less than 255 characters long.")
        String email,

        @NotNull(message = "Salt is required.")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "Salt must be a hexadecimal string.")
        @Size(max = 64, min = 64, message = "Salt must be 64 characters long.")
        String salt,

        @NotNull(message = "Verifier is required.")
        @Pattern(regexp = "^[0-9a-fA-F]+$", message = "Verifier must be a hexadecimal string.")
        @Size(max = 512, min = 512, message = "Verifier must be 512 characters long.")
        String verifier
) {
    public RegistrationRequest {
        email = lowerCase(trimToNull(email));
        salt = trimToNull(salt);
        verifier = trimToNull(verifier);
    }
}
