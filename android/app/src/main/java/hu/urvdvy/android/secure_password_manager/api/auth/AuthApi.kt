package hu.urvdvy.android.secure_password_manager.api.auth

import kotlinx.serialization.Serializable
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.DELETE
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST
import retrofit2.http.Path

const val EMAIL_VERIFICATION_TOKEN_HEADER = "X-SPM-Email-Verification-Token"

@Serializable
data class RegistrationRequest(val email: String, val salt: String, val verifier: String)

@Serializable
data class EmailVerificationCodeRequest(val code: String)

@Serializable
data class LoginInitRequest(val email: String)

@Serializable
data class LoginInitResponse(val salt: String, val serverPublicValue: String)

@Serializable
data class LoginCompleteRequest(val clientPublicValue: String, val clientEvidenceMessage: String)

@Serializable
data class TwoFactorSettingsDto(
    val totp: Boolean = false,
    val email: Boolean = false,
    val recovery: Boolean = false,
    val recoveryCodesRemaining: Long = 0,
)

@Serializable
data class LoginCompleteResponse(
    val serverEvidenceMessage: String,
    val twoFactorRequired: Boolean = false,
    val twoFactor: TwoFactorSettingsDto,
)

@Serializable
data class TwoFactorRequest(val method: String, val code: String? = null)

@Serializable
data class TwoFactorMethodRequest(val method: String)

@Serializable
data class SecondFactorChallengeResponse(val token: String? = null)

interface AuthApi {

    @GET("api/v1/auth/register/modulus")
    suspend fun signedModulus(): Response<ResponseBody>

    @POST("api/v1/auth/register")
    suspend fun register(
        @Body request: RegistrationRequest,
        @Header(EMAIL_VERIFICATION_TOKEN_HEADER) verificationToken: String?,
    ): Response<Unit>

    @POST("api/v1/auth/email-verification/{token}/request-code")
    suspend fun requestEmailCode(@Path("token") token: String): Response<Unit>

    @POST("api/v1/auth/email-verification/{token}/verify")
    suspend fun verifyEmailCode(
        @Path("token") token: String,
        @Body request: EmailVerificationCodeRequest,
    ): Response<Unit>

    @POST("api/v1/auth/login/init")
    suspend fun loginInit(@Body request: LoginInitRequest): Response<LoginInitResponse>

    @POST("api/v1/auth/login/complete")
    suspend fun loginComplete(@Body request: LoginCompleteRequest): Response<LoginCompleteResponse>

    @POST("api/v1/auth/login/2fa/challenge")
    suspend fun secondFactorChallenge(@Body request: TwoFactorMethodRequest): Response<SecondFactorChallengeResponse>

    @POST("api/v1/auth/login/2fa")
    suspend fun secondFactor(
        @Body request: TwoFactorRequest,
        @Header(EMAIL_VERIFICATION_TOKEN_HEADER) verificationToken: String?,
    ): Response<Unit>

    @DELETE("api/v1/logout")
    suspend fun logout(): Response<Unit>
}
