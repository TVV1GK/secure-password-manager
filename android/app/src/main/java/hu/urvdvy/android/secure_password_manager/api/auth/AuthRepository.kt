package hu.urvdvy.android.secure_password_manager.api.auth

import hu.urvdvy.android.secure_password_manager.core.crypto.HexUtil
import hu.urvdvy.android.secure_password_manager.core.crypto.MasterKeyDerivation
import hu.urvdvy.android.secure_password_manager.core.crypto.SignedModulusVerifier
import hu.urvdvy.android.secure_password_manager.core.crypto.SrpClient
import hu.urvdvy.android.secure_password_manager.core.network.ApiCall
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.core.network.LocalFailure
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.SecureRandom
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton

data class PendingRegistration(
    val request: RegistrationRequest,
    val verificationToken: String,
)

sealed interface RegistrationOutcome {
    data object Registered : RegistrationOutcome
    data class EmailVerificationRequired(val pending: PendingRegistration) : RegistrationOutcome
}

@Singleton
class AuthRepository @Inject constructor(
    private val authApi: AuthApi,
    private val apiCall: ApiCall,
    private val keyDerivation: MasterKeyDerivation,
    private val srpClient: SrpClient,
    private val modulusVerifier: SignedModulusVerifier,
    private val secureRandom: SecureRandom,
) {

    suspend fun register(emailInput: String, password: String): RegistrationOutcome {
        val email = normalizeEmail(emailInput)
        verifyServerSrpParameters()

        val salt = ByteArray(SrpClient.SALT_BYTES).also(secureRandom::nextBytes)
        val keys = withContext(Dispatchers.Default) { keyDerivation.derive(password, salt) }
        val verifier = srpClient.createVerifier(email, salt, keys.authSecret)

        return submitRegistration(
            RegistrationRequest(email, HexUtil.toHex(salt), verifier),
            verificationToken = null
        )
    }

    suspend fun verifyEmailCode(token: String, code: String) =
        apiCall { authApi.verifyEmailCode(token, EmailVerificationCodeRequest(code.trim())) }

    suspend fun resendEmailCode(token: String) = apiCall { authApi.requestEmailCode(token) }

    suspend fun completeRegistration(pending: PendingRegistration): RegistrationOutcome =
        submitRegistration(pending.request, pending.verificationToken)

    private suspend fun submitRegistration(
        request: RegistrationRequest,
        verificationToken: String?,
    ): RegistrationOutcome = try {
        apiCall { authApi.register(request, verificationToken) }
        RegistrationOutcome.Registered
    } catch (e: AppException.Api) {
        e.body?.verificationToken
            ?.takeIf { e.status == HTTP_UNPROCESSABLE_CONTENT }
            ?.let { token ->
                RegistrationOutcome.EmailVerificationRequired(
                    PendingRegistration(
                        request,
                        token
                    )
                )
            }
            ?: throw e
    }

    private suspend fun verifyServerSrpParameters() = runCatching {
        apiCall { authApi.signedModulus() }
            .use { body -> body.string() }
            .let { armored -> modulusVerifier.verify(armored) }
    }.getOrElse { throw AppException.Local(LocalFailure.UNTRUSTED_SERVER) }

    private companion object {
        const val HTTP_UNPROCESSABLE_CONTENT = 422

        fun normalizeEmail(email: String): String = email.trim().lowercase(Locale.ROOT)
    }
}
