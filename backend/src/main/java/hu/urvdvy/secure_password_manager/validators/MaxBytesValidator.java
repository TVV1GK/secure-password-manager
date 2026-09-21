package hu.urvdvy.secure_password_manager.validators;

import java.nio.charset.StandardCharsets;

import hu.urvdvy.secure_password_manager.validators.annotations.MaxBytes;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

public class MaxBytesValidator implements ConstraintValidator<MaxBytes, String> {

    private long maxBytes;

    @Override
    public void initialize(MaxBytes constraintAnnotation) {
        long value = constraintAnnotation.value();
        this.maxBytes = switch (constraintAnnotation.unit()) {
            case BYTE -> value;
            case KILOBYTE -> value * 1024L;
            case MEGABYTE -> value * 1024L * 1024L;
            case GIGABYTE -> value * 1024L * 1024L * 1024L;
        };
    }

    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        return value == null || value.getBytes(StandardCharsets.UTF_8).length <= maxBytes;
    }
}
