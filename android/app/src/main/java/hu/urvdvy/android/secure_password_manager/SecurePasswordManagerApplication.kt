package hu.urvdvy.android.secure_password_manager

import android.app.Application
import dagger.hilt.android.HiltAndroidApp
import hu.urvdvy.android.secure_password_manager.core.security.AutoLockManager
import javax.inject.Inject

@HiltAndroidApp
class SecurePasswordManagerApplication : Application() {

    @Inject
    lateinit var autoLockManager: AutoLockManager

    override fun onCreate() {
        super.onCreate()
        autoLockManager.start()
    }
}
