package hu.urvdvy.secure_password_manager.exceptions;

import java.util.Set;

import tools.jackson.core.JsonParser;
import tools.jackson.databind.exc.MismatchedInputException;

public class InvalidEnumLikeValueException extends MismatchedInputException {

    private final Set<String> acceptedValues;

    public InvalidEnumLikeValueException(JsonParser p, Class<?> targetType, Set<String> accepted) {
        super(p, "Cannot deserialize value of type `" + targetType.getName()
                + "`: not one of the values accepted for `" + targetType.getName() + "`", targetType);
        this.acceptedValues = Set.copyOf(accepted);
    }

    public Set<String> getAcceptedValues() {
        return acceptedValues;
    }
}
