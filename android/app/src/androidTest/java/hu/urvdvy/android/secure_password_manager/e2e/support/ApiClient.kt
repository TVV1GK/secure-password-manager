package hu.urvdvy.android.secure_password_manager.e2e.support

import hu.urvdvy.android.secure_password_manager.BuildConfig
import hu.urvdvy.android.secure_password_manager.api.auth.EMAIL_VERIFICATION_TOKEN_HEADER
import hu.urvdvy.android.secure_password_manager.api.auth.EmailVerificationCodeRequest
import hu.urvdvy.android.secure_password_manager.api.auth.RegistrationRequest
import hu.urvdvy.android.secure_password_manager.core.crypto.MasterKeyDerivation
import hu.urvdvy.android.secure_password_manager.core.crypto.SrpClient
import hu.urvdvy.android.secure_password_manager.core.network.ApiErrorBody
import kotlinx.serialization.json.Json
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import org.bouncycastle.util.encoders.Hex
import java.security.SecureRandom
import java.util.Locale
import java.util.concurrent.TimeUnit

class ApiClient(baseUrl: String = BuildConfig.API_BASE_URL) {

    private val baseUrl = baseUrl.trimEnd('/')
    private val http = OkHttpClient.Builder()
        .callTimeout(30, TimeUnit.SECONDS)
        .cookieJar(SessionCookieJar())
        .build()
    private val json = Json { ignoreUnknownKeys = true }
    private val secureRandom = SecureRandom()

    fun register(email: String, password: String) {
        val request = registrationRequest(email.trim().lowercase(Locale.ROOT), password)
        val body = json.encodeToString(request)

        var verificationToken: String? = null
        val code = MailpitCodeFetcher.awaitCode(request.email) {
            post("api/v1/auth/register", body).use { response ->
                if (response.code == HTTP_CREATED) return@use
                check(response.code == HTTP_UNPROCESSABLE_CONTENT) {
                    "Registering ${request.email} must ask for email verification " +
                            "if the mailing service is enabled, " +
                            "but the server answered HTTP ${response.code}."
                }
                verificationToken =
                    json.decodeFromString<ApiErrorBody>(response.body.string()).verificationToken
                        ?: throw IllegalStateException("The server asked for email verification without a token.")
            }
        }

        if (verificationToken != null) {
            post(
                "api/v1/auth/email-verification/$verificationToken/verify",
                json.encodeToString(EmailVerificationCodeRequest(code)),
            ).use { response -> requireSuccess(response) }

            post("api/v1/auth/register", body, EMAIL_VERIFICATION_TOKEN_HEADER to verificationToken)
                .use { response -> requireSuccess(response) }
        }
    }

    private fun registrationRequest(email: String, password: String): RegistrationRequest {
        val salt = ByteArray(SrpClient.SALT_BYTES).also(secureRandom::nextBytes)
        val keys = MasterKeyDerivation().derive(password, salt)
        try {
            val verifier = SrpClient(secureRandom).createVerifier(email, salt, keys.authSecret)
            return RegistrationRequest(email, Hex.toHexString(salt), verifier)
        } finally {
            keys.wipe()
        }
    }

    private fun post(
        path: String,
        jsonBody: String,
        vararg headers: Pair<String, String>
    ): Response {
        val request = Request.Builder()
            .url("$baseUrl/$path")
            .post(jsonBody.toRequestBody(JSON_MEDIA_TYPE))
            .apply { headers.forEach { (name, value) -> header(name, value) } }
            .build()
        return http.newCall(request).execute()
    }

    private fun requireSuccess(response: Response) = check(response.isSuccessful) {
        "${response.request.method} ${response.request.url} failed with HTTP ${response.code}: " +
                response.body.string()
    }

    private class SessionCookieJar : CookieJar {
        private val cookies = mutableMapOf<String, Cookie>()

        @Synchronized
        override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) =
            cookies.forEach { cookie -> this.cookies[cookie.name] = cookie }

        @Synchronized
        override fun loadForRequest(url: HttpUrl): List<Cookie> =
            cookies.values.filter { cookie -> cookie.matches(url) }
    }

    private companion object {
        const val HTTP_CREATED = 201
        const val HTTP_UNPROCESSABLE_CONTENT = 422
        val JSON_MEDIA_TYPE = "application/json".toMediaType()
    }
}
