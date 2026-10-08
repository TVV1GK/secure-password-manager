package hu.urvdvy.android.secure_password_manager.api.twofactor

import hu.urvdvy.android.secure_password_manager.api.auth.AuthApi
import hu.urvdvy.android.secure_password_manager.api.auth.EmailVerificationCodeRequest
import hu.urvdvy.android.secure_password_manager.core.network.ApiCall
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class TwoFactorRepository @Inject constructor(
    private val api: TwoFactorApi,
    private val authApi: AuthApi,
    private val apiCall: ApiCall,
) {

    suspend fun settings(): TwoFactorSettingsDto = apiCall { api.settings() }

    suspend fun beginTotpEnrollment(): TotpEnrollmentResponse =
        apiCall { api.beginTotpEnrollment() }

    suspend fun confirmTotpEnrollment(code: String): List<String> =
        apiCall { api.confirmTotpEnrollment(TotpConfirmRequest(code.trim())) }.let { body ->
            apiCall.decodeOptional<RecoveryCodesResponse>(body)?.recoveryCodes.orEmpty()
        }

    suspend fun beginEmailEnrollment(): String =
        apiCall { api.beginEmailEnrollment() }
            .token
            .also { token ->
                apiCall { authApi.requestEmailCode(token) }
            }

    suspend fun confirmEmailEnrollment(token: String, code: String): List<String> {
        apiCall { authApi.verifyEmailCode(token, EmailVerificationCodeRequest(code.trim())) }
        return apiCall { api.confirmEmailEnrollment(token) }.let { body ->
            apiCall.decodeOptional<RecoveryCodesResponse>(body)?.recoveryCodes.orEmpty()
        }
    }

    suspend fun disable(method: SecondFactorChallenge.Method) =
        apiCall { api.disable(TwoFactorMethodRequest(method.name)) }

    suspend fun regenerateRecoveryCodes(): List<String> =
        apiCall { api.regenerateRecoveryCodes() }.recoveryCodes
}
