import com.android.build.gradle.internal.cxx.configure.gradleLocalProperties
import java.net.URI
import java.util.Base64

fun getLocalProperty(key: String, defaultValue: String): String =
    gradleLocalProperties(rootDir, providers).getProperty(key) ?: defaultValue

fun getLocalProperty(key: String): String? =
    gradleLocalProperties(rootDir, providers).getProperty(key)

val apiBaseUrl = getLocalProperty(
    "spm.api.base-url",
    URI("http", null, "10.0.2.2", 8080, null, null, null).toString(),
).trim()

val mailpitBaseUrl = getLocalProperty(
    "spm.mailpit.base-url",
    URI(apiBaseUrl).let { api ->
        URI(api.scheme, null, api.host, 8025, null, null, null).toString()
    },
).trim()

val pgpPublicKeyFilePath = getLocalProperty("spm.pgp.public-key-file-path")?.trim()
    ?.takeIf { path -> path.isNotEmpty() }
val pgpPublicKeyBase64Property = getLocalProperty("spm.pgp.public-key-base64")?.trim()
    ?.takeIf { value -> value.isNotEmpty() }

val pgpPublicKeyBase64: String = when {
    pgpPublicKeyFilePath == null && pgpPublicKeyBase64Property == null -> throw GradleException(
        "Set either `spm.pgp.public-key-file-path` or `spm.pgp.public-key-base64` in local.properties " +
                "to the backend's PGP public key.",
    )

    pgpPublicKeyFilePath != null && pgpPublicKeyBase64Property != null -> throw GradleException(
        "Only one of `spm.pgp.public-key-file-path` and `spm.pgp.public-key-base64` may be set in local.properties.",
    )

    pgpPublicKeyBase64Property != null -> {
        val keyBytes = try {
            Base64.getMimeDecoder().decode(pgpPublicKeyBase64Property)
        } catch (e: IllegalArgumentException) {
            throw GradleException(
                "The value of `spm.pgp.public-key-base64` is not valid Base64.",
                e
            )
        }
        if (keyBytes.isEmpty()) {
            throw GradleException("The value of `spm.pgp.public-key-base64` decodes to an empty key.")
        }
        Base64.getEncoder().encodeToString(keyBytes)
    }

    else -> {
        val pgpPublicKeyFile = rootProject.layout.projectDirectory.file(pgpPublicKeyFilePath!!)
        providers.fileContents(pgpPublicKeyFile).asBytes.orNull
            ?.let { key -> Base64.getEncoder().encodeToString(key) }
            ?: throw GradleException(
                "The PGP public key file `${pgpPublicKeyFile.asFile}` does not exist.",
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

        testInstrumentationRunner = "hu.urvdvy.android.secure_password_manager.HiltTestRunner"
        testInstrumentationRunnerArguments["clearPackageData"] = "true"
        testInstrumentationRunnerArguments["useTestStorageService"] = "true"
        testInstrumentationRunnerArguments["mailpitBaseUrl"] = mailpitBaseUrl

        buildConfigField("String", "API_BASE_URL", "\"$apiBaseUrl\"")
        buildConfigField("String", "PGP_PUBLIC_KEY_BASE64", "\"$pgpPublicKeyBase64\"")
    }

    buildTypes {
        debug {
            buildConfigField("boolean", "REQUEST_LOCAL_NETWORK", "true")
            enableUnitTestCoverage = true
            enableAndroidTestCoverage = true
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
    testOptions {
        execution = "ANDROIDX_TEST_ORCHESTRATOR"
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.material)

    implementation(libs.androidx.activity.compose)
    @Suppress("AvoidDuplicateDependencies") implementation(platform(libs.androidx.compose.bom))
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
    @Suppress("AvoidDuplicateDependencies") ksp(libs.hilt.android.compiler)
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
    debugImplementation(libs.androidx.compose.ui.test.manifest)

    testImplementation(libs.junit)
    androidTestImplementation(libs.androidx.junit)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.test.rules)
    androidTestUtil(libs.androidx.test.orchestrator)
    androidTestUtil(libs.androidx.test.services)
    @Suppress("AvoidDuplicateDependencies") androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.hilt.android.testing)
    @Suppress("AvoidDuplicateDependencies") kspAndroidTest(libs.hilt.android.compiler)
}
