package hu.urvdvy.android.secure_password_manager.core.session

import kotlinx.serialization.Serializable

@Serializable
data class SecondFactorChallenge(
    val emailAddress: String,
    val totpEnabled: Boolean = false,
    val emailEnabled: Boolean = false,
    val recoveryEnabled: Boolean = false,
    val recoveryCodesRemaining: Long = 0,
) {
    enum class Method {
        TOTP,
        EMAIL,
        RECOVERY_CODE,
    }

    val availableMethods: List<Method>
        get() = buildList {
            if (totpEnabled) add(Method.TOTP)
            if (emailEnabled) add(Method.EMAIL)
            if (recoveryEnabled && recoveryCodesRemaining > 0L) add(Method.RECOVERY_CODE)
        }
}
