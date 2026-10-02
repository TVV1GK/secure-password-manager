package hu.urvdvy.android.secure_password_manager.core.security

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class VaultKeyHolder @Inject constructor() {

    private var key: ByteArray? = null

    private val _isUnlocked = MutableStateFlow(false)
    val isUnlocked: StateFlow<Boolean> = _isUnlocked.asStateFlow()

    @Synchronized
    fun unlock(vaultKey: ByteArray) {
        key?.fill(0)
        key = vaultKey.copyOf()
        _isUnlocked.value = true
    }

    @Synchronized
    fun lock() {
        key?.fill(0)
        key = null
        _isUnlocked.value = false
    }

    @Synchronized
    fun <T> withKey(block: (ByteArray) -> T): T? = key?.let(block)
}
