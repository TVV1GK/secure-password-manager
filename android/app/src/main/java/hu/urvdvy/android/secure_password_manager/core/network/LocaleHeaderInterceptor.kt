package hu.urvdvy.android.secure_password_manager.core.network

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import okhttp3.Interceptor
import okhttp3.Response
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class LocaleHeaderInterceptor @Inject constructor(
    @ApplicationContext private val context: Context,
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request().newBuilder()
            .header(HEADER_ACCEPT_LANGUAGE, currentLanguageTag())
            .build()
        return chain.proceed(request)
    }

    private fun currentLanguageTag(): String {
        val locales = context.resources.configuration.locales
        if (locales.isEmpty) {
            return FALLBACK_LANGUAGE
        }
        return locales[0].toLanguageTag().ifBlank { FALLBACK_LANGUAGE }
    }

    private companion object {
        const val HEADER_ACCEPT_LANGUAGE = "Accept-Language"
        val FALLBACK_LANGUAGE: String = Locale.ENGLISH.language
    }
}
