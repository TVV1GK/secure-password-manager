package hu.urvdvy.android.secure_password_manager.core.network

import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import okhttp3.ResponseBody
import retrofit2.Response
import java.io.IOException
import javax.inject.Inject
import javax.inject.Singleton

@Serializable
data class ApiErrorBody(
    val status: Int? = null,
    val error: String? = null,
    val triesLeft: Int? = null,
    val retryAfterMilliseconds: Long? = null,
    val verificationToken: String? = null,
    val errors: Map<String, List<String>>? = null,
)

sealed class AppException(message: String? = null, cause: Throwable? = null) :
    Exception(message, cause) {
    class Api(val status: Int, val body: ApiErrorBody?) : AppException(body?.displayMessage())
    class Offline(cause: Throwable) : AppException(cause.message, cause)
    class Local(val reason: LocalFailure) : AppException(reason.name)
}

enum class LocalFailure {
    WRONG_PASSWORD,
    SERVER_NOT_AUTHENTICATED,
    UNTRUSTED_SERVER,
    NO_LOCAL_ACCOUNT,
    ITEM_TOO_LARGE,
    BIOMETRIC_UNAVAILABLE,
}

private fun ApiErrorBody.displayMessage(): String? =
    error ?: errors?.values?.flatten()?.distinct()?.joinToString(separator = "\n")?.ifBlank { null }

const val MALFORMED_RESPONSE = -1

@Singleton
class ApiCall @Inject constructor(
    val json: Json,
) {

    suspend operator fun <T> invoke(request: suspend () -> Response<T>): T =
        try {
            request().let { response ->
                if (response.isSuccessful) {
                    @Suppress("UNCHECKED_CAST")
                    (response.body() ?: Unit) as T
                } else {
                    throw AppException.Api(response.code(), parseError(response))
                }
            }
        } catch (e: IOException) {
            throw AppException.Offline(e)
        } catch (_: SerializationException) {
            throw AppException.Api(status = MALFORMED_RESPONSE, body = null)
        }

    inline fun <reified T> decodeOptional(responseBody: ResponseBody): T? =
        try {
            return responseBody
                .use { body -> body.string() }
                .takeIf(String::isNotBlank)
                ?.let { text -> json.decodeFromString<T>(text) }
        } catch (_: SerializationException) {
            throw AppException.Api(status = MALFORMED_RESPONSE, body = null)
        }

    private fun parseError(response: Response<*>): ApiErrorBody? = runCatching {
        response.errorBody()?.string()?.let { body -> json.decodeFromString<ApiErrorBody>(body) }
    }.getOrNull()
}
