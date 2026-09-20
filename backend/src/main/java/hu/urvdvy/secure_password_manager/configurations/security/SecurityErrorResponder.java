package hu.urvdvy.secure_password_manager.configurations.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;

import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;

import hu.urvdvy.secure_password_manager.dtos.exception.ApiExceptionResponse;
import jakarta.servlet.http.HttpServletResponse;
import tools.jackson.databind.ObjectMapper;

public final class SecurityErrorResponder {

    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();

    public static void respond(HttpServletResponse response, HttpStatus status, String message, Throwable cause)
            throws IOException {
        ApiExceptionResponse body = new ApiExceptionResponse(Instant.now(), status.value(), message, cause);

        response.setStatus(status.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(OBJECT_MAPPER.writeValueAsString(body));
    }

    public static void respond(HttpServletResponse response, HttpStatus status, String message) throws IOException {
        respond(response, status, message, null);
    }
}
