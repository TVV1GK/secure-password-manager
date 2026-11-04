package hu.urvdvy.android.secure_password_manager.api.twofactor

import hu.urvdvy.android.secure_password_manager.api.auth.EMAIL_VERIFICATION_TOKEN_HEADER
import kotlinx.serialization.Serializable
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.HTTP
import retrofit2.http.Header
import retrofit2.http.PATCH
import retrofit2.http.POST

@Serializable
data class TwoFactorSettingsDto(
    val totp: Boolean = false,
    val email: Boolean = false,
    val mailingEnabled: Boolean = false,
    val recovery: Boolean = false,
    val recoveryCodesRemaining: Long = 0,
)

@Serializable
data class RecoveryCodesResponse(val recoveryCodes: List<String> = emptyList())

@Serializable
data class TwoFactorMethodRequest(val method: String)

@Serializable
data class TotpEnrollmentResponse(
    val secret: String,
    val provisioningUri: String,
    val digits: Int = 6,
    val periodSeconds: Int = 30,
)

@Serializable
data class TotpConfirmRequest(val code: String)

@Serializable
data class EmailVerificationTokenResponse(val token: String)

interface TwoFactorApi {

    @GET("api/v1/auth/2fa")
    suspend fun settings(): Response<TwoFactorSettingsDto>

    @PATCH("api/v1/auth/2fa")
    suspend fun regenerateRecoveryCodes(): Response<RecoveryCodesResponse>

    @HTTP(method = "DELETE", path = "api/v1/auth/2fa", hasBody = true)
    suspend fun disable(@Body request: TwoFactorMethodRequest): Response<Unit>

    @POST("api/v1/auth/2fa/totp/enrollment")
    suspend fun beginTotpEnrollment(): Response<TotpEnrollmentResponse>

    @POST("api/v1/auth/2fa/totp/enrollment/confirm")
    suspend fun confirmTotpEnrollment(@Body request: TotpConfirmRequest): Response<ResponseBody>

    @POST("api/v1/auth/2fa/email/enrollment")
    suspend fun beginEmailEnrollment(): Response<EmailVerificationTokenResponse>

    @POST("api/v1/auth/2fa/email/enrollment/confirm")
    suspend fun confirmEmailEnrollment(
        @Header(EMAIL_VERIFICATION_TOKEN_HEADER) verificationToken: String,
    ): Response<ResponseBody>
}
