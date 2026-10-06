package hu.urvdvy.android.secure_password_manager.ui.common

import androidx.activity.compose.LocalActivity
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import javax.crypto.Cipher

class BiometricAuthenticationCallback(
    private val onSuccess: (Cipher) -> Unit = {},
    private val onFailure: () -> Unit = {}
) : BiometricPrompt.AuthenticationCallback() {

    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) =
        result.cryptoObject?.cipher
            ?.let { authenticated -> onSuccess(authenticated) }
            ?: onFailure()

    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onFailure()
}

class BiometricPromptLauncher(private val activity: FragmentActivity?) {

    fun authenticate(
        title: String,
        subtitle: String,
        negativeButtonText: String,
        cipher: Cipher,
        onSuccess: (Cipher) -> Unit,
        onFailure: () -> Unit = {},
    ) {
        activity
            ?.let { host ->
                BiometricPrompt(
                    host,
                    ContextCompat.getMainExecutor(host),
                    BiometricAuthenticationCallback(onSuccess, onFailure)
                )
            }
            ?.run {
                authenticate(
                    BiometricPrompt.PromptInfo.Builder()
                        .setTitle(title)
                        .setSubtitle(subtitle)
                        .setNegativeButtonText(negativeButtonText)
                        .setAllowedAuthenticators(BIOMETRIC_STRONG)
                        .setConfirmationRequired(false)
                        .build(),
                    BiometricPrompt.CryptoObject(cipher),
                )
            }
            ?: onFailure()
    }
}

@Composable
fun rememberBiometricPromptLauncher(): BiometricPromptLauncher =
    (LocalActivity.current as? FragmentActivity).let { activity ->
        remember(activity) { BiometricPromptLauncher(activity) }
    }
