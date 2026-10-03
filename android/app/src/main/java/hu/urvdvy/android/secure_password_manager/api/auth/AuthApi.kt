package hu.urvdvy.android.secure_password_manager.api.auth

import kotlinx.serialization.Serializable
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST
import retrofit2.http.Path

const val EMAIL_VERIFICATION_TOKEN_HEADER = "X-SPM-Email-Verification-Token"

@Serializable
data class RegistrationRequest(val email: String, val salt: String, val verifier: String)

@Serializable
data class EmailVerificationCodeRequest(val code: String)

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
}
