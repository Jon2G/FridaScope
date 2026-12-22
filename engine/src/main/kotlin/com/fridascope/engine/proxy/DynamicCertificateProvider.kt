package com.fridascope.engine.proxy

import com.fridascope.engine.ssl.LocalCaGenerator
import com.fridascope.engine.ssl.LocalCaMaterial
import java.net.Socket
import java.security.KeyPair
import java.security.Principal
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.util.Locale
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLEngine
import javax.net.ssl.X509ExtendedKeyManager

/**
 * Thread-safe bounded LRU cache of dynamically signed per-host TLS [SSLContext]s
 * backed by a managed [LocalCaMaterial].
 *
 * Uses a direct [X509ExtendedKeyManager] instead of PKCS12 KeyStore serialization to
 * avoid empty-password Conscrypt bugs on Android and eliminate unnecessary keystore overhead.
 */
class DynamicCertificateProvider(
    private val maxCacheEntries: Int = DEFAULT_MAX_CACHE_ENTRIES,
) {
    init {
        require(maxCacheEntries >= 1) { "maxCacheEntries must be >= 1, got $maxCacheEntries" }
    }

    private val lock = Any()
    private var activeCaSha256Hex: String? = null
    private var sharedLeafKeyPair: KeyPair? = null

    private val cache = object : LinkedHashMap<String, SSLContext>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SSLContext>?): Boolean {
            return size > maxCacheEntries
        }
    }

    fun sslContextForHost(ca: LocalCaMaterial, rawHost: String): SSLContext {
        val normalizedHost = normalizeCacheKey(rawHost)
        val leafKeyPair: KeyPair

        synchronized(lock) {
            if (activeCaSha256Hex != ca.derSha256Hex) {
                cache.clear()
                activeCaSha256Hex = ca.derSha256Hex
            }
            cache[normalizedHost]?.let { return it }
            leafKeyPair = sharedLeafKeyPair ?: LocalCaGenerator.generateRsaKeyPair(2048).also {
                sharedLeafKeyPair = it
            }
        }

        // Issue leaf cert outside lock so concurrent hosts don't serialize on RSA signing.
        val issued = LocalCaGenerator.issueLeafCertificate(
            ca = ca,
            host = normalizedHost,
            leafKeyPair = leafKeyPair,
        )
        val chain = arrayOf(issued.certificate, ca.certificate)
        val keyManager = StaticServerKeyManager(
            privateKey = issued.privateKey,
            certificateChain = chain,
        )
        val sslContext = SSLContext.getInstance("TLS")
        sslContext.init(arrayOf(keyManager), null, null)

        synchronized(lock) {
            if (activeCaSha256Hex != ca.derSha256Hex) {
                // CA changed while we were minting; do not pollute the new CA's cache.
                return sslContext
            }
            return cache.putIfAbsent(normalizedHost, sslContext) ?: sslContext
        }
    }

    fun clear() {
        synchronized(lock) {
            cache.clear()
            activeCaSha256Hex = null
        }
    }

    fun cacheSize(): Int = synchronized(lock) { cache.size }

    internal fun normalizeCacheKey(rawHost: String): String {
        val trimmed = rawHost.trim()
        require(trimmed.isNotEmpty()) { "Host must not be blank" }

        val hostOnly = when {
            trimmed.startsWith("[") -> {
                val closeBracket = trimmed.indexOf(']')
                if (closeBracket > 1) {
                    trimmed.substring(1, closeBracket)
                } else {
                    trimmed
                }
            }
            trimmed.count { it == ':' } == 1 -> {
                // host:port (not raw IPv6 which has >= 2 colons)
                trimmed.substringBefore(':')
            }
            else -> trimmed
        }

        val normalized = LocalCaGenerator.normalizeHost(hostOnly)
        return if (LocalCaGenerator.parseIpAddressLiteral(normalized) != null) {
            normalized.lowercase(Locale.US)
        } else {
            normalized.lowercase(Locale.US)
        }
    }

    internal class StaticServerKeyManager(
        private val privateKey: PrivateKey,
        private val certificateChain: Array<X509Certificate>,
    ) : X509ExtendedKeyManager() {
        private fun matchesKeyType(keyType: String?): Boolean {
            if (keyType.isNullOrBlank()) return false
            val alg = privateKey.algorithm
            return keyType.equals(alg, ignoreCase = true) ||
                (alg.equals("RSA", ignoreCase = true) && keyType.startsWith("RSA", ignoreCase = true))
        }

        override fun getClientAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? = null

        override fun chooseClientAlias(
            keyType: Array<out String>?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? = null

        override fun getServerAliases(keyType: String?, issuers: Array<out Principal>?): Array<String>? =
            if (matchesKeyType(keyType)) arrayOf(SERVER_ALIAS) else null

        override fun chooseServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            socket: Socket?,
        ): String? = if (matchesKeyType(keyType)) SERVER_ALIAS else null

        override fun chooseEngineServerAlias(
            keyType: String?,
            issuers: Array<out Principal>?,
            engine: SSLEngine?,
        ): String? = if (matchesKeyType(keyType)) SERVER_ALIAS else null

        override fun getCertificateChain(alias: String?): Array<X509Certificate>? =
            if (alias == SERVER_ALIAS) certificateChain.copyOf() else null

        override fun getPrivateKey(alias: String?): PrivateKey? =
            if (alias == SERVER_ALIAS) privateKey else null

        companion object {
            internal const val SERVER_ALIAS = "fridascope-leaf"
        }
    }

    companion object {
        const val DEFAULT_MAX_CACHE_ENTRIES: Int = 256
    }
}
