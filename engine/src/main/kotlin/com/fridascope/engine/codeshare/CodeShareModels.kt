package com.fridascope.engine.codeshare

import kotlinx.serialization.Serializable

@Serializable
data class CodeShareSummary(
    val owner: String,
    val slug: String,
    val title: String,
    val description: String = "",
    val likes: String = "",
    val views: String = "",
    val category: String = "",
    val recommended: Boolean = false,
) {
    val fullSlug: String
        get() = "$owner/$slug"

    val webUrl: String
        get() = "https://codeshare.frida.re/@$owner/$slug/"
}

@Serializable
data class CachedCodeShareScript(
    val owner: String,
    val slug: String,
    val projectId: String = "",
    val projectName: String,
    val description: String = "",
    val fridaVersion: String = "",
    val likes: String = "",
    val source: String,
    val fetchedAtIso: String = "",
    val enabled: Boolean = false,
) {
    val fullSlug: String
        get() = "$owner/$slug"

    val webUrl: String
        get() = "https://codeshare.frida.re/@$owner/$slug/"
}

object CodeShareCatalog {
    val RECOMMENDED: List<CodeShareSummary> = listOf(
        CodeShareSummary(
            owner = "ravanmalik13",
            slug = "bypass-all-root-detection--methods",
            title = "Bypass All Root Detection Methods",
            description = "Hooks File.exists, Runtime.exec(\"su\"), Build.TAGS, SystemProperties, RootBeer, Xposed, Magisk, and libc native su checks.",
            category = "Root Avoidance",
            recommended = true,
        ),
        CodeShareSummary(
            owner = "dzonerzy",
            slug = "fridantiroot",
            title = "fridantiroot",
            description = "Popular Android anti-root check avoidance covering common binaries, packages, and Build properties.",
            likes = "54",
            views = "200K",
            category = "Root Avoidance",
            recommended = true,
        ),
        CodeShareSummary(
            owner = "enovella",
            slug = "anti-frida-bypass",
            title = "anti-frida-bypass",
            description = "Avoids common native anti-Frida string and library checks on Android.",
            category = "Anti-Frida",
            recommended = true,
        ),
        CodeShareSummary(
            owner = "fadeevab",
            slug = "intercept-android-apk-crypto-operations",
            title = "Intercept Android APK Crypto Operations",
            description = "Traces Android Java Cipher, SecretKeySpec, and IvParameterSpec encryption/decryption calls.",
            category = "Crypto",
            recommended = true,
        ),
        CodeShareSummary(
            owner = "dzonerzy",
            slug = "aesinfo",
            title = "AES Info",
            description = "Inspects AES keys, IVs, and plaintext/ciphertext buffers during Android crypto operations.",
            category = "Crypto",
            recommended = true,
        ),
        CodeShareSummary(
            owner = "owen800q",
            slug = "okhttp3-interceptor",
            title = "OkHttp3 Interceptor",
            description = "Intercepts and logs OkHttp3 requests and responses at the Java layer.",
            category = "Network",
            recommended = true,
        ),
        CodeShareSummary(
            owner = "oleavr",
            slug = "who-does-it-call",
            title = "Who Does It Call",
            description = "Native Stalker-based call tracer by Frida's author for discovering which functions a native routine invokes.",
            category = "Tracing",
            recommended = true,
        ),
        CodeShareSummary(
            owner = "lichao890427",
            slug = "find-android-hook",
            title = "Find Android Hook",
            description = "Inspects loaded classes and methods to locate Android runtime hooks.",
            category = "Tracing",
            recommended = true,
        ),
    )

    val QUICK_SEARCH_TOPICS: List<String> = listOf(
        "Popular",
        "root",
        "anti-frida",
        "okhttp",
        "crypto",
        "keystore",
        "ssl",
        "trace",
    )
}
