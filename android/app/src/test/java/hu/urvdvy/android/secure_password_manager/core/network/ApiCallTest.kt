package hu.urvdvy.android.secure_password_manager.core.network

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.ResponseBody.Companion.toResponseBody
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Test
import retrofit2.Response
import java.io.IOException

class ApiCallTest {

    @Serializable
    private data class Payload(val value: String)

    private val apiCall = ApiCall(
        Json {
            ignoreUnknownKeys = true
            explicitNulls = false
            encodeDefaults = true
        }
    )

    private fun jsonBody(text: String) = text.toResponseBody(JSON)

    private inline fun <reified E : Throwable> callFailing(noinline request: suspend () -> Response<Payload>): E =
        assertThrows(E::class.java) { runBlocking { apiCall(request) } }

    @Test
    fun returnsTheBodyOfASuccessfulResponse() {
        val result = runBlocking { apiCall { Response.success(Payload("ok")) } }

        assertEquals(Payload("ok"), result)
    }

    @Test
    fun returnsUnitForASuccessfulResponseWithoutBody() {
        val result = runBlocking { apiCall<Unit> { Response.success(null) } }

        assertSame(Unit, result)
    }

    @Test
    fun parsesTheErrorBodyOfAFailedResponse() {
        val exception = callFailing<AppException.Api> {
            Response.error(
                429,
                jsonBody("""{"status":429,"error":"Too many attempts.","triesLeft":0,"retryAfterMilliseconds":5000,"extra":1}"""),
            )
        }

        assertEquals(429, exception.status)
        assertEquals(
            ApiErrorBody(
                status = 429,
                error = "Too many attempts.",
                triesLeft = 0,
                retryAfterMilliseconds = 5000
            ),
            exception.body,
        )
        assertEquals("Too many attempts.", exception.message)
    }

    @Test
    fun joinsDistinctValidationErrorsIntoTheMessage() {
        val exception = callFailing<AppException.Api> {
            Response.error(
                400,
                jsonBody(
                    """
                    {"errors":{"email":["Email invalid.","Email required.","Short."],"password":["Password required.","Short."]}}
                    """.trimIndent()
                ),
            )
        }

        assertEquals(
            "Email invalid.\nEmail required.\nShort.\nPassword required.",
            exception.message
        )
    }

    @Test
    fun hasNoMessageForEmptyValidationErrors() {
        val exception = callFailing<AppException.Api> {
            Response.error(400, jsonBody("""{"errors":{"email":[]}}"""))
        }

        assertNull(exception.message)
    }

    @Test
    fun mapsIoFailuresToOffline() {
        val cause = IOException("Connection refused")

        val exception = callFailing<AppException.Offline> { throw cause }

        assertSame(cause, exception.cause)
    }

    @Test
    fun mapsSerializationFailuresToAMalformedResponse() {
        val exception =
            callFailing<AppException.Api> { throw SerializationException("Unexpected JSON") }

        assertEquals(MALFORMED_RESPONSE, exception.status)
        assertNull(exception.body)
    }

    @Test
    fun decodeOptionalDecodesABody() {
        assertEquals(Payload("ok"), apiCall.decodeOptional<Payload>(jsonBody("""{"value":"ok"}""")))
    }

    @Test
    fun decodeOptionalReturnsNullForABlankBody() {
        assertNull(apiCall.decodeOptional<Payload>(jsonBody("")))
        assertNull(apiCall.decodeOptional<Payload>(jsonBody("  \n")))
    }

    @Test
    fun decodeOptionalRejectsAMalformedBody() {
        val exception = assertThrows(AppException.Api::class.java) {
            apiCall.decodeOptional<Payload>(jsonBody("""{"other":1}"""))
        }

        assertEquals(MALFORMED_RESPONSE, exception.status)
    }

    private companion object {
        val JSON = "application/json".toMediaType()
    }
}
