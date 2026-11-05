package hu.urvdvy.android.secure_password_manager.e2e.support

import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit
import kotlin.time.Duration.Companion.seconds

object MailpitCodeFetcher {

    private val http = OkHttpClient.Builder().callTimeout(30, TimeUnit.SECONDS).build()

    private val mailpitBaseUrl: String =
        InstrumentationRegistry.getArguments().getString(MAILPIT_ARGUMENT)?.trimEnd('/')
            ?: throw IllegalStateException("The `$MAILPIT_ARGUMENT` instrumentation argument is missing.")

    private val codeLine = Regex("(?m)^\\s*(\\d+)\\s*$")

    fun awaitCode(
        email: String,
        timeoutMillis: Long = 30.seconds.inWholeMilliseconds,
        trigger: () -> Unit
    ): String {
        val known = messageIds(email)
        trigger()

        val deadline = System.currentTimeMillis() + timeoutMillis
        while (System.currentTimeMillis() < deadline) {
            val fresh = messageIds(email).firstOrNull { id -> id !in known }
            if (fresh != null) {
                val text =
                    getJson("$mailpitBaseUrl/api/v1/message/$fresh")["Text"]!!.jsonPrimitive.content

                val code = codeLine.find(text)?.groupValues?.get(1)
                when {
                    code == null -> throw IllegalStateException("The email to $email carries no verification code:\n$text")
                    code.length != EndToEndTest.EMAIL_CODE_LENGTH -> throw IllegalStateException("The email to $email carries a verification code of unexpected length: $code")
                    else -> return code
                }
            }
            Thread.sleep(POLL_INTERVAL_MILLIS)
        }
        throw IllegalStateException("No verification code reached $email in Mailpit ($mailpitBaseUrl) within ${timeoutMillis}ms.")
    }

    private fun messageIds(email: String): List<String> {
        val url = "$mailpitBaseUrl/api/v1/search".toHttpUrl().newBuilder()
            .addQueryParameter("query", "to:\"$email\"")
            .build()
        return getJson(url.toString())["messages"]!!.jsonArray
            .map { message -> message.jsonObject["ID"]!!.jsonPrimitive.content }
    }

    private fun getJson(url: String): JsonObject =
        http.newCall(Request.Builder().url(url).get().build()).execute().use { response ->
            check(response.isSuccessful) { "GET $url failed with HTTP ${response.code}." }
            Json.parseToJsonElement(response.body.string()).jsonObject
        }

    private const val MAILPIT_ARGUMENT = "mailpitBaseUrl"
    private val POLL_INTERVAL_MILLIS = 1.seconds.inWholeMilliseconds
}
