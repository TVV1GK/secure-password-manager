package hu.urvdvy.android.secure_password_manager.ui.common

import android.content.Context
import androidx.annotation.PluralsRes
import androidx.annotation.StringRes
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import hu.urvdvy.android.secure_password_manager.R
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.core.network.LocalFailure

sealed interface UiText {
    data class Raw(val value: String) : UiText
    class Resource(@param:StringRes val id: Int, vararg val args: Any) : UiText
    class Plural(@param:PluralsRes val id: Int, val count: Int) : UiText
    data class Lines(val parts: List<UiText>) : UiText

    @Composable
    fun resolve(): String = when (this) {
        is Raw -> value
        is Resource -> stringResource(id, *args)
        is Plural -> pluralStringResource(id, count, count)
        is Lines -> @Suppress("SimplifiableCallChain") parts.map { part -> part.resolve() }
            .joinToString(separator = "\n")
    }

    fun resolve(context: Context): String = when (this) {
        is Raw -> value
        is Resource -> context.getString(id, *args)
        is Plural -> context.resources.getQuantityString(id, count, count)
        is Lines -> parts.joinToString(separator = "\n") { part -> part.resolve(context) }
    }
}

fun Throwable.toUiText(): UiText = when (this) {
    is AppException.Api -> {
        val message = message?.let(UiText::Raw) ?: UiText.Resource(R.string.error_generic)
        val triesLeft = body?.triesLeft
        if (triesLeft != null && triesLeft > 0) {
            UiText.Lines(listOf(message, UiText.Plural(R.plurals.error_tries_left, triesLeft)))
        } else {
            message
        }
    }

    is AppException.Offline -> UiText.Resource(R.string.error_offline)

    is AppException.Local -> UiText.Resource(
        when (reason) {
            LocalFailure.WRONG_PASSWORD -> R.string.error_wrong_password
            LocalFailure.SERVER_NOT_AUTHENTICATED -> R.string.error_server_not_authenticated
            LocalFailure.UNTRUSTED_SERVER -> R.string.error_untrusted_server
            LocalFailure.NO_LOCAL_ACCOUNT -> R.string.error_no_local_account
            LocalFailure.ITEM_TOO_LARGE -> R.string.error_item_too_large
            LocalFailure.BIOMETRIC_UNAVAILABLE -> R.string.error_biometric_unavailable
        }
    )

    else -> UiText.Resource(R.string.error_generic)
}
