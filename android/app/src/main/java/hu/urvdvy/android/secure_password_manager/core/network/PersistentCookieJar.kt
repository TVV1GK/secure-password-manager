package hu.urvdvy.android.secure_password_manager.core.network

import hu.urvdvy.android.secure_password_manager.core.storage.EncryptedSessionStore
import hu.urvdvy.android.secure_password_manager.core.storage.StoredCookie
import okhttp3.Cookie
import okhttp3.CookieJar
import okhttp3.HttpUrl
import java.util.concurrent.CopyOnWriteArrayList
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class PersistentCookieJar @Inject constructor(
    private val store: EncryptedSessionStore,
) : CookieJar {

    private val cookies = CopyOnWriteArrayList<Cookie>()

    fun restore() {
        val restored = store.readCookies().map { storedCookie -> storedCookie.toCookie() }
        cookies.clear()
        cookies.addAll(restored)
    }

    override fun saveFromResponse(url: HttpUrl, cookies: List<Cookie>) {
        if (cookies.isEmpty()) {
            return
        }

        val incoming = cookies.map { cookie -> cookie.toStoredCookie() }
        this.cookies.removeAll { existing ->
            val storedCookie = existing.toStoredCookie()
            incoming.any { sc -> sc.identifiesSameCookieAs(storedCookie) }
        }
        val now = System.currentTimeMillis()
        this.cookies.addAll(cookies.filter { cookie -> cookie.expiresAt >= now })

        persist()
    }

    override fun loadForRequest(url: HttpUrl): List<Cookie> {
        val now = System.currentTimeMillis()
        val toRemove = cookies.filter { cookie -> cookie.expiresAt < now }
        if (toRemove.isNotEmpty()) {
            cookies.removeAll(toRemove.toSet())
            persist()
        }

        return cookies.filter { cookie -> cookie.matches(url) }
    }

    fun hasCookies(): Boolean = cookies.isNotEmpty()

    fun clear() {
        cookies.clear()
        store.writeCookies(emptyList())
    }

    private fun persist() {
        store.writeCookies(cookies.map { cookie -> cookie.toStoredCookie() })
    }

    private fun StoredCookie.identifiesSameCookieAs(other: StoredCookie): Boolean =
        name == other.name && domain == other.domain && path == other.path

    private fun Cookie.toStoredCookie(): StoredCookie = StoredCookie(
        name = name,
        value = value,
        domain = domain,
        path = path,
        hostOnly = hostOnly,
        secure = secure,
        httpOnly = httpOnly,
        expiresAtEpochMillis = expiresAt,
    )

    private fun StoredCookie.toCookie(): Cookie = Cookie.Builder()
        .name(name)
        .value(value)
        .apply { if (hostOnly) hostOnlyDomain(domain) else domain(domain) }
        .path(path)
        .apply { if (secure) secure() }
        .apply { if (httpOnly) httpOnly() }
        .apply { if (expiresAtEpochMillis != SESSION_COOKIE_EXPIRY) expiresAt(expiresAtEpochMillis) }
        .build()

    private companion object {
        const val SESSION_COOKIE_EXPIRY = Long.MAX_VALUE
    }
}
