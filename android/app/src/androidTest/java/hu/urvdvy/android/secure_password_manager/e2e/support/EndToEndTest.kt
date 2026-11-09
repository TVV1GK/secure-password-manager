package hu.urvdvy.android.secure_password_manager.e2e.support

import android.app.LocaleManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.LocaleList
import android.view.WindowManager
import androidx.appcompat.app.AppLocalesMetadataHolderService
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.android.testing.HiltAndroidRule
import dagger.hilt.components.SingletonComponent
import hu.urvdvy.android.secure_password_manager.MainActivity
import hu.urvdvy.android.secure_password_manager.core.preference.Language
import hu.urvdvy.android.secure_password_manager.core.security.AutoLockManager
import hu.urvdvy.android.secure_password_manager.core.storage.SettingsStore
import org.junit.Before
import org.junit.Rule
import org.junit.rules.ExternalResource
import org.junit.rules.RuleChain
import org.junit.rules.TestRule
import java.util.UUID
import kotlin.time.Duration.Companion.seconds

abstract class EndToEndTest {

    @get:Rule(order = 0)
    val hiltRule = HiltAndroidRule(this)

    @get:Rule(order = 1)
    val localNetworkPermission: TestRule =
        if (Build.VERSION.SDK_INT >= LOCAL_NETWORK_PERMISSION_SDK) {
            GrantPermissionRule.grant(LOCAL_NETWORK_PERMISSION)
        } else {
            RuleChain.emptyRuleChain()
        }

    @get:Rule(order = 2)
    val appStartup = object : ExternalResource() {
        override fun before() {
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            val app = EntryPointAccessors.fromApplication(
                instrumentation.targetContext.applicationContext,
                AppStartupEntryPoint::class.java,
            )
            applyLanguage(Language.ENGLISH)
            instrumentation.runOnMainSync {
                app.settingsStore().themeMode.value.apply()
                app.autoLockManager().start()
            }
        }

        override fun after() = applyLanguage(Language.SYSTEM)
    }

    private fun applyLanguage(language: Language) {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val context = instrumentation.targetContext
            markAppCompatLocalesSynced(context)
            val locales =
                language.tag?.let(LocaleList::forLanguageTags) ?: LocaleList.getEmptyLocaleList()
            context.getSystemService(LocaleManager::class.java).applicationLocales = locales
        } else {
            instrumentation.runOnMainSync { language.apply() }
        }
    }

    private fun markAppCompatLocalesSynced(context: Context) {
        context.packageManager.setComponentEnabledSetting(
            ComponentName(context, AppLocalesMetadataHolderService::class.java),
            PackageManager.COMPONENT_ENABLED_STATE_ENABLED,
            PackageManager.DONT_KILL_APP,
        )
    }

    @get:Rule(order = 3)
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Before
    fun keepScreenOn() {
        composeRule.activityRule.scenario.onActivity { activity ->
            activity.setShowWhenLocked(true)
            activity.setTurnScreenOn(true)
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
    }

    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface AppStartupEntryPoint {
        fun settingsStore(): SettingsStore
        fun autoLockManager(): AutoLockManager
    }

    protected val app by lazy { AppRobot(composeRule) }

    protected fun registerAccountAndLogin(email: String = EMAIL, password: String = PASSWORD) {
        ApiClient().register(email, password)
        app.loginToVault(email, password)
    }

    protected fun wrongDigitOnlyCode(code: String) =
        if (code == "0".repeat(code.length)) "1".repeat(code.length) else "0".repeat(code.length)

    companion object {
        val EMAIL = "e2e-${UUID.randomUUID()}@example.com"
        const val PASSWORD = "a-very-strong-PASSWORD-for-testing"
        const val EMAIL_CODE_LENGTH = 6
        const val RECOVERY_CODE_COUNT = 10
        val RESEND_COOLDOWN_MILLIS = 31.seconds.inWholeMilliseconds

        const val INVALID_CREDENTIALS = "Invalid credentials."
        const val INVALID_CODE = "The email verification code is invalid or expired."
        const val TOTP_MISMATCH = "does not match the expected code"
        const val RECOVERY_CODE_ALREADY_USED = "The recovery code has already been used."

        private const val LOCAL_NETWORK_PERMISSION = "android.permission.ACCESS_LOCAL_NETWORK"
        private const val LOCAL_NETWORK_PERMISSION_SDK = 37
    }
}
