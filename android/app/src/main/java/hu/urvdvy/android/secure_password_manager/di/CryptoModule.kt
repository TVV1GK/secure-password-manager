package hu.urvdvy.android.secure_password_manager.di

import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import hu.urvdvy.android.secure_password_manager.BuildConfig
import java.util.Base64
import javax.inject.Qualifier

@Qualifier
@Retention(AnnotationRetention.BINARY)
annotation class PinnedPgpCertificate

@Module
@InstallIn(SingletonComponent::class)
object CryptoModule {

    @Provides
    @PinnedPgpCertificate
    fun providePinnedPgpCertificate(): ByteArray =
        Base64.getDecoder().decode(BuildConfig.PGP_PUBLIC_KEY_BASE64)
}
