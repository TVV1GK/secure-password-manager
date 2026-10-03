package hu.urvdvy.android.secure_password_manager.api.auth

import kotlinx.serialization.Serializable
import okhttp3.ResponseBody
import retrofit2.Response
import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST

const val EMAIL_VERIFICATION_TOKEN_HEADER = "X-SPM-Email-Verification-Token"

@Serializable
data class RegistrationRequest(val email: String, val salt: String, val verifier: String)

interface AuthApi {

    @GET("api/v1/auth/register/modulus")
    suspend fun signedModulus(): Response<ResponseBody>

    @POST("api/v1/auth/register")
    suspend fun register(
        @Body request: RegistrationRequest,
        @Header(EMAIL_VERIFICATION_TOKEN_HEADER) verificationToken: String?,
    ): Response<Unit>
}
