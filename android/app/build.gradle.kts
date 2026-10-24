import com.android.build.gradle.internal.cxx.configure.gradleLocalProperties
import java.util.Base64

fun getLocalProperty(key: String, defaultValue: String?): String? {
    val localProps = gradleLocalProperties(rootDir, providers)
    return providers.gradleProperty(key).orNull ?: localProps.getProperty(key) ?: defaultValue
}

fun getLocalProperty(key: String): String? = getLocalProperty(key, null)

val apiBaseUrl = getLocalProperty("spm.api.base-url", "http://10.0.2.2:8080")?.trim()

val pgpPublicKey = getLocalProperty("spm.pgp.public-key")?.trim()
    ?.takeIf { key -> key.isNotEmpty() }
    ?: throw GradleException(
        "Set `spm.pgp.public-key` in local.properties to the backend's PGP public key.",
    )
val pgpPublicKeyBase64: String =
    if (pgpPublicKey.startsWith("-----BEGIN PGP PUBLIC KEY BLOCK-----")) {
        Base64.getEncoder().encodeToString(pgpPublicKey.toByteArray(Charsets.UTF_8))
    } else {
        try {
            Base64.getEncoder().encodeToString(Base64.getDecoder().decode(pgpPublicKey))
        } catch (e: IllegalArgumentException) {
            throw GradleException(
                "`spm.pgp.public-key` is neither an armored key block nor valid Base64.",
                e
            )
        }
    }

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
    alias(libs.plugins.hilt)
}

android {
    namespace = "hu.urvdvy.android.secure_password_manager"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "hu.urvdvy.android.secure_password_manager"
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        buildConfigField("String", "API_BASE_URL", "\"$apiBaseUrl\"")
        buildConfigField("String", "PGP_PUBLIC_KEY_BASE64", "\"$pgpPublicKeyBase64\"")
    }

    buildTypes {
        debug {
            buildConfigField("boolean", "REQUEST_LOCAL_NETWORK", "true")
        }
        release {
            buildConfigField("boolean", "REQUEST_LOCAL_NETWORK", "false")
            optimization {
                enable = false
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_25
        targetCompatibility = JavaVersion.VERSION_25
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    packaging {
        resources {
            pickFirsts += "/META-INF/LICENSE.md"
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.material)

    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.compose.material3)

    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.viewmodel.ktx)
    implementation(libs.androidx.lifecycle.process)

    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.biometric)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.work.runtime.ktx)

    implementation(libs.hilt.android)
    ksp(libs.hilt.android.compiler)
    implementation(libs.androidx.hilt.lifecycle.viewmodel.compose)

    implementation(libs.retrofit)
    implementation(libs.retrofit.kotlinx.serialization)
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)

    implementation(libs.bouncycastle.bcprov)
    implementation(libs.bouncycastle.bcpg)
    implementation(libs.java.otp)

    implementation(libs.zxing.core)

    debugImplementation(libs.androidx.compose.ui.tooling)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
}
