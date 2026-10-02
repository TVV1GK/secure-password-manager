package hu.urvdvy.android.secure_password_manager

import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import dagger.hilt.android.AndroidEntryPoint
import hu.urvdvy.android.secure_password_manager.core.security.AutoLockManager
import hu.urvdvy.android.secure_password_manager.ui.route.AppRoot
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme
import javax.inject.Inject

@AndroidEntryPoint
class MainActivity : AppCompatActivity() {

    @Inject
    lateinit var autoLockManager: AutoLockManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        enableEdgeToEdge()
        requestLocalNetworkAccessIfNeeded()

        setContent {
            SecurePasswordManagerTheme {
                AppRoot()
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        autoLockManager.onUserInteraction()
    }

    private fun requestLocalNetworkAccessIfNeeded() {
        @Suppress("SimplifyBooleanWithConstants")
        if (BuildConfig.REQUEST_LOCAL_NETWORK &&
            Build.VERSION.SDK_INT >= LOCAL_NETWORK_PERMISSION_SDK &&
            checkSelfPermission(LOCAL_NETWORK_PERMISSION) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(LOCAL_NETWORK_PERMISSION), 0)
        }
    }

    private companion object {
        const val LOCAL_NETWORK_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK"
        const val LOCAL_NETWORK_PERMISSION_SDK = 37
    }
}
