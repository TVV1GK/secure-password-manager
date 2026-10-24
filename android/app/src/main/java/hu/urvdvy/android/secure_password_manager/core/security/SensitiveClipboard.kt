package hu.urvdvy.android.secure_password_manager.core.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import dagger.hilt.android.qualifiers.ApplicationContext
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.time.Duration.Companion.minutes
import kotlin.time.toJavaDuration

@Singleton
class SensitiveClipboard @Inject constructor(
    @ApplicationContext private val context: Context,
) {

    fun copy(label: String, text: String, sensitive: Boolean = true) {
        val clipboard = context.getSystemService(ClipboardManager::class.java) ?: return
        val clipId = UUID.randomUUID().toString()
        val clip = ClipData.newPlainText(label, text).apply {
            description.extras = PersistableBundle().apply {
                putString(EXTRA_CLIP_ID, clipId)
                if (sensitive) {
                    putBoolean(
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            ClipDescription.EXTRA_IS_SENSITIVE
                        } else {
                            "android.content.extra.IS_SENSITIVE"
                        },
                        true
                    )
                }
            }
        }
        @Suppress("UsePropertyAccessSyntax")
        clipboard.setPrimaryClip(clip)

        val workManager = WorkManager.getInstance(context)
        if (sensitive) {
            val request = OneTimeWorkRequestBuilder<ClearClipboardWorker>()
                .setInitialDelay(CLEAR_AFTER.toJavaDuration())
                .setInputData(workDataOf(EXTRA_CLIP_ID to clipId))
                .build()
            workManager.enqueueUniqueWork(WORK_NAME, ExistingWorkPolicy.REPLACE, request)
        } else {
            workManager.cancelUniqueWork(WORK_NAME)
        }
    }

    companion object {
        val CLEAR_AFTER = 1.minutes
        internal const val EXTRA_CLIP_ID = "spm.extra.clipId"
        private const val WORK_NAME = "spm.clipboard.clearSensitive"
    }
}

class ClearClipboardWorker(
    context: Context,
    params: WorkerParameters,
) : CoroutineWorker(context, params) {

    override suspend fun doWork(): Result {
        val clipboard = applicationContext.getSystemService(ClipboardManager::class.java)
            ?: return Result.success()
        val clipId = inputData.getString(SensitiveClipboard.EXTRA_CLIP_ID)

        val current = clipboard.primaryClipDescription
        val replaced = current != null &&
                current.extras?.getString(SensitiveClipboard.EXTRA_CLIP_ID) != clipId
        if (!replaced) clipboard.clearPrimaryClip()
        return Result.success()
    }
}
