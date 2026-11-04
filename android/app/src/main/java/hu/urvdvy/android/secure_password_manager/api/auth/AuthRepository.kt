package hu.urvdvy.android.secure_password_manager.api.auth

import hu.urvdvy.android.secure_password_manager.api.twofactor.TwoFactorMethodRequest
import hu.urvdvy.android.secure_password_manager.core.crypto.MasterKeyDerivation
import hu.urvdvy.android.secure_password_manager.core.crypto.SignedModulusVerifier
import hu.urvdvy.android.secure_password_manager.core.crypto.SrpClient
import hu.urvdvy.android.secure_password_manager.core.network.ApiCall
import hu.urvdvy.android.secure_password_manager.core.network.AppException
import hu.urvdvy.android.secure_password_manager.core.network.LocalFailure
import hu.urvdvy.android.secure_password_manager.core.network.MALFORMED_RESPONSE
import hu.urvdvy.android.secure_password_manager.core.security.VaultKeyHolder
import hu.urvdvy.android.secure_password_manager.core.security.VaultUnlocker
import hu.urvdvy.android.secure_password_manager.core.session.SecondFactorChallenge
import hu.urvdvy.android.secure_password_manager.core.session.SessionManager
import hu.urvdvy.android.secure_password_manager.core.storage.LocalAccount
import hu.urvdvy.android.secure_password_manager.core.storage.LocalAccountStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.bouncycastle.util.encoders.Hex
import java.security.SecureRandom
import java.util.Locale
import javax.inject.Inject
import javax.inject.Singleton

sealed interface LoginOutcome {
    data object SignedIn : LoginOutcome
    data class SecondFactorRequired(val challenge: SecondFactorChallenge) : LoginOutcome
}

data class PendingRegistration(
    val request: RegistrationRequest,
    val verificationToken: String,
)

sealed interface RegistrationOutcome {
    data object Registered : RegistrationOutcome
    data class EmailVerificationRequired(val pending: PendingRegistration) : RegistrationOutcome
}

@Singleton
class AuthRepository @Inject constructor(
    private val authApi: AuthApi,
    private val apiCall: ApiCall,
    private val sessionManager: SessionManager,
    private val keyDerivation: MasterKeyDerivation,
    private val srpClient: SrpClient,
    private val modulusVerifier: SignedModulusVerifier,
    private val localAccountStore: LocalAccountStore,
    private val vaultUnlocker: VaultUnlocker,
    private val keyHolder: VaultKeyHolder,
    private val secureRandom: SecureRandom,
) {

    private var pendingVaultKey: ByteArray? = null

    suspend fun register(emailInput: String, password: String): RegistrationOutcome {
        verifyServerSrpParameters()

        val email = normalizeEmail(emailInput)
        val salt = ByteArray(SrpClient.SALT_BYTES).also(secureRandom::nextBytes)
        val keys = withContext(Dispatchers.Default) { keyDerivation.derive(password, salt) }
        val verifier = srpClient.createVerifier(email, salt, keys.authSecret)

        return submitRegistration(
            RegistrationRequest(email, Hex.toHexString(salt), verifier),
            verificationToken = null
        )
    }

    suspend fun verifyEmailCode(token: String, code: String) =
        apiCall { authApi.verifyEmailCode(token, EmailVerificationCodeRequest(code.trim())) }

    suspend fun resendEmailCode(token: String) = apiCall { authApi.requestEmailCode(token) }

    suspend fun completeRegistration(pending: PendingRegistration): RegistrationOutcome =
        submitRegistration(pending.request, pending.verificationToken)

    suspend fun login(emailInput: String, password: String): LoginOutcome {
        verifyServerSrpParameters()

        val email = normalizeEmail(emailInput)
        sessionManager.prepareLogin(email)

        val init = apiCall { authApi.loginInit(LoginInitRequest(email)) }
        val saltHex = init.salt.lowercase(Locale.ROOT).padStart(SrpClient.SALT_HEX_LENGTH, '0')
        val salt = runCatching { Hex.decodeStrict(saltHex) }
            .getOrElse { throw AppException.Local(LocalFailure.SERVER_NOT_AUTHENTICATED) }
        val keys = withContext(Dispatchers.Default) { keyDerivation.derive(password, salt) }
        try {
            val proof = runCatching {
                srpClient.respond(email, salt, keys.authSecret, init.serverPublicValue)
            }.getOrElse { throw AppException.Local(LocalFailure.SERVER_NOT_AUTHENTICATED) }
            val completion = apiCall {
                authApi.loginComplete(
                    LoginCompleteRequest(
                        proof.clientPublicValueHex,
                        proof.clientEvidenceMessageHex
                    )
                )
            }
            if (!proof.verifyServer(completion.serverEvidenceMessage)) {
                logout()
                throw AppException.Local(LocalFailure.SERVER_NOT_AUTHENTICATED)
            }

            localAccountStore.writeAccount(
                LocalAccount(
                    email = email,
                    srpSaltHex = saltHex,
                    keyCheck = vaultUnlocker.createKeyCheck(keys.vaultKey)
                )
            )

            return completion.twoFactor
                .takeIf { completion.twoFactorRequired }
                ?.let { twoFactor ->
                    replacePendingVaultKey(keys.vaultKey.copyOf())
                    val challenge = SecondFactorChallenge(
                        emailAddress = email,
                        totpEnabled = twoFactor.totp,
                        emailEnabled = twoFactor.email && twoFactor.mailingEnabled,
                        recoveryEnabled = twoFactor.recovery,
                        recoveryCodesRemaining = twoFactor.recoveryCodesRemaining,
                    )
                    sessionManager.beginSecondFactor(challenge)
                    LoginOutcome.SecondFactorRequired(challenge)
                }
                ?: run {
                    finalizeLogin(email, keys.vaultKey)
                    LoginOutcome.SignedIn
                }
        } finally {
            keys.wipe()
        }
    }

    suspend fun initSecondFactorChallenge(
        method: SecondFactorChallenge.Method
    ): SecondFactorChallengeResponse = apiCall {
        authApi.secondFactorChallenge(TwoFactorMethodRequest(method.name))
    }.also { response ->
        when (method) {
            SecondFactorChallenge.Method.EMAIL -> {
                response.token ?: throw AppException.Api(status = MALFORMED_RESPONSE, body = null)
            }

            else -> throw NotImplementedError("Unsupported second factor method for challenge: $method")
        }
    }

    suspend fun submitSecondFactor(
        challenge: SecondFactorChallenge,
        method: SecondFactorChallenge.Method,
        code: String,
        emailToken: String?,
    ) {
        when (method) {
            SecondFactorChallenge.Method.EMAIL -> {
                requireNotNull(emailToken) { "The email code must be requested first." }
                    .let { token ->
                        apiCall {
                            authApi.verifyEmailCode(
                                token,
                                EmailVerificationCodeRequest(code.trim())
                            )
                        }
                        apiCall { authApi.secondFactor(TwoFactorRequest(method.name), token) }
                    }
            }

            else -> {
                apiCall {
                    authApi.secondFactor(
                        TwoFactorRequest(method.name, code.trim()),
                        verificationToken = null
                    )
                }
            }
        }
        finalizeLogin(challenge.emailAddress, pendingVaultKey)
    }

    suspend fun logout() = runCatching {
        try {
            apiCall { authApi.logout() }
        } finally {
            replacePendingVaultKey(null)
            sessionManager.clear()
        }
    }

    @Synchronized
    private fun finalizeLogin(email: String, vaultKey: ByteArray?) {
        sessionManager.markAuthenticated(email)
        vaultKey?.let { key -> keyHolder.unlock(key) }
        replacePendingVaultKey(null)
    }

    @Synchronized
    private fun replacePendingVaultKey(key: ByteArray?) {
        pendingVaultKey?.fill(0)
        pendingVaultKey = key
    }

    private suspend fun submitRegistration(
        request: RegistrationRequest,
        verificationToken: String?,
    ): RegistrationOutcome = try {
        apiCall { authApi.register(request, verificationToken) }
        RegistrationOutcome.Registered
    } catch (e: AppException.Api) {
        e.body?.verificationToken
            ?.takeIf { e.status == HTTP_UNPROCESSABLE_CONTENT }
            ?.let { token ->
                RegistrationOutcome.EmailVerificationRequired(
                    PendingRegistration(
                        request,
                        token
                    )
                )
            }
            ?: throw e
    }

    private suspend fun verifyServerSrpParameters() = runCatching {
        apiCall { authApi.signedModulus() }
            .use { body -> body.string() }
            .let { armored -> modulusVerifier.verify(armored) }
    }.onFailure { e ->
        if (e !is AppException.Offline) {
            throw AppException.Local(LocalFailure.UNTRUSTED_SERVER)
        }
        throw e
    }

    private companion object {
        const val HTTP_UNPROCESSABLE_CONTENT = 422

        fun normalizeEmail(email: String): String = email.trim().lowercase(Locale.ROOT)
    }
}
