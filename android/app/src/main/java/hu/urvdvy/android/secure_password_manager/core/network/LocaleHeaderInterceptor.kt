package hu.urvdvy.android.secure_password_manager.core.network

import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import okhttp3.Interceptor
import okhttp3.Response
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class LocaleHeaderInterceptor @Inject constructor() : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request().newBuilder()
            .header(HEADER_ACCEPT_LANGUAGE, currentLanguageTag())
            .build()
        return chain.proceed(request)
    }

    private fun currentLanguageTag(): String {
        val appLocales = AppCompatDelegate.getApplicationLocales()
        val locales = if (appLocales.isEmpty) LocaleListCompat.getAdjustedDefault() else appLocales
        return locales[0]?.toLanguageTag()?.ifBlank { null } ?: FALLBACK_LANGUAGE
    }

    private companion object {
        const val HEADER_ACCEPT_LANGUAGE = "Accept-Language"
        val FALLBACK_LANGUAGE: String = Locale.ENGLISH.language
    }
}
