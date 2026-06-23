package hu.urvdvy.secure_password_manager.dtos.registration;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegisterRequest(

        @NotBlank
        @Email
        @Size(max = 254)
        String email,

        @NotBlank
        @Pattern(regexp = "^[0-9a-fA-F]+$")
        @Size(max = 64, min = 64)
        String salt,

        @NotBlank
        @Pattern(regexp = "^[0-9a-fA-F]+$")
        @Size(max = 512, min = 512)
        String verifier
) { }
