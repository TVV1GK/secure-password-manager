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
    private var backgroundedAt: Long? = null

    private val started = AtomicBoolean(false)
    private var watchdog: Job? = null

    fun start() {
        if (!started.compareAndSet(false, true)) {
            return
        }
        ProcessLifecycleOwner.get().lifecycle.addObserver(this)
    }

    override fun onStop(owner: LifecycleOwner) {
        backgroundedAt = SystemClock.elapsedRealtime()
        watchdog?.cancel()
        watchdog = scope.launch {
            while (keyHolder.isUnlocked.value) {
                delay(CHECK_INTERVAL)
                lockIfExpired()
            }
        }
    }

    override fun onStart(owner: LifecycleOwner) {
        watchdog?.cancel()
        watchdog = null
        lockIfExpired()
        backgroundedAt = null
    }

    private fun lockIfExpired() {
        val since = backgroundedAt ?: return
        val backgroundFor = SystemClock.elapsedRealtime() - since
        if (keyHolder.isUnlocked.value && backgroundFor >= settingsStore.autoLockTimeout.value.millis) {
            keyHolder.lock()
        }
    }

    private companion object {
        val CHECK_INTERVAL = 5.seconds
    }
}
