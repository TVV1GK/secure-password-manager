package hu.urvdvy.secure_password_manager.dtos.login;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import static org.apache.commons.lang3.StringUtils.lowerCase;
import static org.apache.commons.lang3.StringUtils.trimToNull;

public record LoginInitRequest(

        @NotNull(message = "Email is required.")
        @Email(message = "Invalid email format.")
        @Size(max = 254, message = "Email must be less than 255 characters long.")
        String email
) {
    public LoginInitRequest {
        email = lowerCase(trimToNull(email));
    }
}
