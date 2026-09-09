package hu.urvdvy.secure_password_manager.security;

import java.io.Serializable;
import java.util.UUID;

public record AccountPrincipal(UUID id, String email) implements Serializable {
}
