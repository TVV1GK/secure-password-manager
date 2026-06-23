package hu.urvdvy.secure_password_manager.dtos;

import lombok.AccessLevel;
import lombok.NoArgsConstructor;

@NoArgsConstructor(access = AccessLevel.PRIVATE)
public final class DtoHelper {

    public static boolean isNotBlank(String value) {
        return value != null && !value.isBlank();
    }
}
