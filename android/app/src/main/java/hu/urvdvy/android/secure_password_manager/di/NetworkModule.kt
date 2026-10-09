package hu.urvdvy.android.secure_password_manager.di

import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import hu.urvdvy.android.secure_password_manager.BuildConfig
import hu.urvdvy.android.secure_password_manager.api.auth.AuthApi
import hu.urvdvy.android.secure_password_manager.api.twofactor.TwoFactorApi
import hu.urvdvy.android.secure_password_manager.api.vault.VaultApi
import hu.urvdvy.android.secure_password_manager.core.network.LocaleHeaderInterceptor
import hu.urvdvy.android.secure_password_manager.core.network.PersistentCookieJar
import hu.urvdvy.android.secure_password_manager.core.network.UnauthorizedInterceptor
import kotlinx.serialization.json.Json
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import retrofit2.Retrofit
import retrofit2.converter.kotlinx.serialization.asConverterFactory
import java.util.concurrent.TimeUnit
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object NetworkModule {

    @Provides
    @Singleton
    fun provideOkHttpClient(
        cookieJar: PersistentCookieJar,
        localeHeaderInterceptor: LocaleHeaderInterceptor,
        unauthorizedInterceptor: UnauthorizedInterceptor,
    ): OkHttpClient = OkHttpClient.Builder()
        .cookieJar(cookieJar)
        .addInterceptor(localeHeaderInterceptor)
        .addInterceptor(unauthorizedInterceptor)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .callTimeout(30, TimeUnit.SECONDS)
        .build()

    @Provides
    @Singleton
    fun provideRetrofit(client: OkHttpClient, json: Json): Retrofit = Retrofit.Builder()
        .baseUrl(BuildConfig.API_BASE_URL)
        .client(client)
        .addConverterFactory(json.asConverterFactory("application/json".toMediaType()))
        .build()

    @Provides
    @Singleton
    fun provideAuthApi(retrofit: Retrofit): AuthApi = retrofit.create(AuthApi::class.java)

    @Provides
    @Singleton
    fun provideTwoFactorApi(retrofit: Retrofit): TwoFactorApi =
        retrofit.create(TwoFactorApi::class.java)

    @Provides
    @Singleton
    fun provideVaultApi(retrofit: Retrofit): VaultApi = retrofit.create(VaultApi::class.java)
}
