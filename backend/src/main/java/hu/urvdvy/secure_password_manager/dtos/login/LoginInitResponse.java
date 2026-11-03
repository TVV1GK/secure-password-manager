package hu.urvdvy.secure_password_manager.dtos.login;

import lombok.experimental.FieldNameConstants;

@FieldNameConstants
public record LoginInitResponse(

        String salt,
        String serverPublicValue
) {
}
