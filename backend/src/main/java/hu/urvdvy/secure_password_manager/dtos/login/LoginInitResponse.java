package hu.urvdvy.secure_password_manager.dtos.login;

public record LoginInitResponse(

        String salt,
        String serverPublicValue
) {
}
