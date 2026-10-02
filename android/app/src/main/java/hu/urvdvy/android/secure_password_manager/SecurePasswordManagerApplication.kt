package hu.urvdvy.android.secure_password_manager

import android.app.Application
import dagger.hilt.android.HiltAndroidApp
import hu.urvdvy.android.secure_password_manager.app.apply
import hu.urvdvy.android.secure_password_manager.core.security.AutoLockManager
import hu.urvdvy.android.secure_password_manager.core.storage.SettingsStore
import javax.inject.Inject

@HiltAndroidApp
class SecurePasswordManagerApplication : Application() {

    @Inject
    lateinit var settingsStore: SettingsStore

    @Inject
    lateinit var autoLockManager: AutoLockManager

    override fun onCreate() {
        super.onCreate()
        settingsStore.themeMode.value.apply()
        autoLockManager.start()
    }
}
