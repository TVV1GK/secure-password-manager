package hu.urvdvy.android.secure_password_manager.core.security

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.PersistableBundle
import dagger.hilt.android.qualifiers.ApplicationContext
import hu.urvdvy.android.secure_password_manager.di.ApplicationScope
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.time.Duration.Companion.minutes

@Singleton
class SensitiveClipboard @Inject constructor(
    @ApplicationContext private val context: Context,
    @param:ApplicationScope private val scope: CoroutineScope,
) {

    private var clearJob: Job? = null

    fun copy(label: String, text: String, sensitive: Boolean = true) {
        val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText(label, text).apply {
            if (sensitive) {
                description.extras = PersistableBundle().apply {
                    @SuppressLint("InlinedApi")
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        @Suppress("UsePropertyAccessSyntax")
        clipboard.setPrimaryClip(clip)

        clearJob?.cancel()
        if (sensitive) {
            clearJob = scope.launch(Dispatchers.Main) {
                delay(CLEAR_AFTER_MILLIS)
                clipboard.primaryClip
                    ?.takeIf { current ->
                        current.itemCount > 0 && current.getItemAt(0).text?.toString() == text
                    }
                    ?.also { clipboard.clearPrimaryClip() }
            }
        }
    }

    companion object {
        val CLEAR_AFTER_MILLIS = 1L.minutes
    }
}
