package hu.urvdvy.android.secure_password_manager.core.security

import android.os.SystemClock
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import hu.urvdvy.android.secure_password_manager.core.storage.SettingsStore
import hu.urvdvy.android.secure_password_manager.di.ApplicationScope
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import javax.inject.Inject
import javax.inject.Singleton
import kotlin.time.Duration.Companion.seconds

@Singleton
class AutoLockManager @Inject constructor(
    private val keyHolder: VaultKeyHolder,
    private val settingsStore: SettingsStore,
    @param:ApplicationScope private val scope: CoroutineScope,
) : DefaultLifecycleObserver {

    @Volatile
    private var lastInteraction = SystemClock.elapsedRealtime()

    private val started = AtomicBoolean(false)
    private var watchdog: Job? = null

    fun start() {
        if (!started.compareAndSet(false, true)) {
            return
        }
        ProcessLifecycleOwner.get().lifecycle.addObserver(this)

        scope.launch {
            keyHolder.isUnlocked.collectLatest { unlocked ->
                watchdog?.cancel()
                if (unlocked) {
                    onUserInteraction()
                    watchdog = scope.launch {
                        while (scope.isActive) {
                            delay(CHECK_INTERVAL_MILLIS)
                            lockIfIdle()
                        }
                    }
                }
            }
        }
    }

    fun onUserInteraction() {
        lastInteraction = SystemClock.elapsedRealtime()
    }

    override fun onStart(owner: LifecycleOwner) {
        lockIfIdle()
    }

    private fun lockIfIdle() {
        val idleFor = SystemClock.elapsedRealtime() - lastInteraction
        if (keyHolder.isUnlocked.value && idleFor >= settingsStore.autoLockTimeout.value.millis) {
            keyHolder.lock()
        }
    }

    private companion object {
        val CHECK_INTERVAL_MILLIS = 5.seconds
    }
}
