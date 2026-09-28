package hu.urvdvy.android.secure_password_manager.core.session

import kotlinx.serialization.Serializable

enum class SecondFactorMethod {
    TOTP,
    EMAIL,
    RECOVERY_CODE,
}

@Serializable
data class SecondFactorChallenge(
    val emailAddress: String,
    val totpEnabled: Boolean = false,
    val emailEnabled: Boolean = false,
    val recoveryEnabled: Boolean = false,
    val recoveryCodesRemaining: Long = 0,
) {
    val availableMethods: List<SecondFactorMethod>
        get() = buildList {
            if (totpEnabled) add(SecondFactorMethod.TOTP)
            if (emailEnabled) add(SecondFactorMethod.EMAIL)
            if (recoveryEnabled && recoveryCodesRemaining > 0L) add(SecondFactorMethod.RECOVERY_CODE)
        }
}
