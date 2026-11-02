package hu.urvdvy.secure_password_manager.validators;

import java.util.Set;

import org.junit.jupiter.api.AfterAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import hu.urvdvy.secure_password_manager.validators.annotations.MaxBytes;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Validation;
import jakarta.validation.Validator;
import jakarta.validation.ValidatorFactory;

public class MaxBytesValidatorTest {

    private static ValidatorFactory validatorFactory;
    private static Validator validator;

    private record Bytes(@MaxBytes(4) String value) {
    }

    private record Kilobyte(@MaxBytes(value = 1, unit = MaxBytes.Unit.KILOBYTE) String value) {
    }

    private record Megabyte(@MaxBytes(value = 1, unit = MaxBytes.Unit.MEGABYTE) String value) {
    }

    private record CustomMessage(@MaxBytes(value = 1, message = "test") String value) {
    }

    @BeforeAll
    public static void createValidator() {
        validatorFactory = Validation.buildDefaultValidatorFactory();
        validator = validatorFactory.getValidator();
    }

    @AfterAll
    public static void closeValidator() {
        validatorFactory.close();
    }

    private static boolean isValid(Object bean) {
        return validator.validate(bean).isEmpty();
    }

    @Test
    public void acceptsNull() {
        assertTrue(isValid(new Bytes(null)));
    }

    @Test
    public void acceptsTheEmptyString() {
        assertTrue(isValid(new Bytes("")));
    }

    @Test
    public void acceptsAValueOfExactlyTheLimit() {
        assertTrue(isValid(new Bytes("abcd")));
    }

    @Test
    public void rejectsAValueOverTheLimit() {
        assertEquals(1, validator.validate(new Bytes("abcde")).size());
    }

    @Test
    public void countsTheUtf8BytesInsteadOfTheCharacters() {
        assertTrue(isValid(new Bytes("éé")));
        assertEquals(1, validator.validate(new Bytes("ééa")).size());
    }

    @Test
    public void measuresKilobytesAs1024Bytes() {
        assertTrue(isValid(new Kilobyte("a".repeat(1024))));
        assertEquals(1, validator.validate(new Kilobyte("a".repeat(1025))).size());
    }

    @Test
    public void measuresMegabytesAs1024Kilobytes() {
        assertTrue(isValid(new Megabyte("a".repeat(1024 * 1024))));
        assertEquals(1, validator.validate(new Megabyte("a".repeat(1024 * 1024 + 1))).size());
    }

    @Test
    public void interpolatesTheLimitIntoTheDefaultMessage() {
        Set<ConstraintViolation<Kilobyte>> violations = validator.validate(new Kilobyte("a".repeat(1025)));

        assertEquals("Data storage size cannot exceed 1 KB", violations.iterator().next().getMessage());
    }

    @Test
    public void usesTheCustomMessage() {
        Set<ConstraintViolation<CustomMessage>> violations = validator.validate(new CustomMessage("ab"));

        assertEquals("test", violations.iterator().next().getMessage());
    }
}
