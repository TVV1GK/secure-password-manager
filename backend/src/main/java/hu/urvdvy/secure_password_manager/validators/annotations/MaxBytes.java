package hu.urvdvy.secure_password_manager.validators.annotations;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import hu.urvdvy.secure_password_manager.validators.MaxBytesValidator;
import jakarta.validation.Constraint;
import jakarta.validation.Payload;
import lombok.Getter;

@Target({ ElementType.FIELD })
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = MaxBytesValidator.class)
public @interface MaxBytes {

    String message() default "Data storage size cannot exceed {value} {unit}";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};

    int value();

    Unit unit() default Unit.BYTE;

    @Getter
    public enum Unit {
        BYTE("B"),
        KILOBYTE("KB"),
        MEGABYTE("MB"),
        GIGABYTE("GB");

        private final String unit;

        Unit(String unit) {
            this.unit = unit;
        }

        @Override
        public String toString() {
            return unit;
        }
    }
}
