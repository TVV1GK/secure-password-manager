package hu.urvdvy.android.secure_password_manager

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import dagger.hilt.android.AndroidEntryPoint
import hu.urvdvy.android.secure_password_manager.app.AppRoot
import hu.urvdvy.android.secure_password_manager.ui.theme.SecurePasswordManagerTheme

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            SecurePasswordManagerTheme {
                AppRoot()
            }
        }
    }
}
