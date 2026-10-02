package hu.urvdvy.android.secure_password_manager.core.preference;

@Suppress("UNUSED")
enum class AutoLockTimeout(val minutes: Int) {
    ONE_MINUTE(1),
    TWO_MINUTES(2),
    FIVE_MINUTES(5),
    TEN_MINUTES(10),
    FIFTEEN_MINUTES(15),
    ;

    val millis: Long get() = minutes * 60_000L

    companion object {
        val DEFAULT = FIVE_MINUTES
    }
}
