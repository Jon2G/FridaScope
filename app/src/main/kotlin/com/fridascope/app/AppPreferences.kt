package com.fridascope.app

import android.content.Context
import android.content.SharedPreferences
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.SessionReport

/**
 * Minimal synchronous boolean persistence abstraction so [AppPreferences] can be
 * tested directly on the JVM without requiring Android runtime Robolectric mocks.
 */
interface BooleanPreferenceStore {
    fun getBoolean(key: String, defaultValue: Boolean): Boolean

    /**
     * Persists [value] synchronously (blocking until flushed to storage) so an
     * immediate process kill (`am force-stop`) cannot lose the setting.
     */
    fun putBooleanSync(key: String, value: Boolean): Boolean

    fun getInt(key: String, defaultValue: Int): Int = defaultValue

    fun putIntSync(key: String, value: Int): Boolean = true
}

class SharedPreferencesBooleanStore(
    private val prefs: SharedPreferences,
) : BooleanPreferenceStore {
    override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
        prefs.getBoolean(key, defaultValue)

    override fun putBooleanSync(key: String, value: Boolean): Boolean =
        prefs.edit().putBoolean(key, value).commit()

    override fun getInt(key: String, defaultValue: Int): Int =
        prefs.getInt(key, defaultValue)

    override fun putIntSync(key: String, value: Int): Boolean =
        prefs.edit().putInt(key, value).commit()
}

/**
 * Persisted application preferences for FridaScope standalone settings.
 */
class AppPreferences(
    private val store: BooleanPreferenceStore,
) {
    constructor(context: Context) : this(
        SharedPreferencesBooleanStore(
            context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        ),
    )

    fun isAvoidRootDetectionEnabled(): Boolean =
        store.getBoolean(KEY_AVOID_ROOT_DETECTION, DEFAULT_AVOID_ROOT_DETECTION)

    fun setAvoidRootDetection(enabled: Boolean): Boolean =
        store.putBooleanSync(KEY_AVOID_ROOT_DETECTION, enabled)

    fun isCaptureNetworkBodiesEnabled(): Boolean =
        store.getBoolean(KEY_CAPTURE_NETWORK_BODIES, DEFAULT_CAPTURE_NETWORK_BODIES)

    fun setCaptureNetworkBodies(enabled: Boolean): Boolean =
        store.putBooleanSync(KEY_CAPTURE_NETWORK_BODIES, enabled)

    fun getFridaPort(): Int {
        val raw = store.getInt(KEY_FRIDA_PORT, DEFAULT_FRIDA_PORT)
        return if (raw in 1..65535) raw else DEFAULT_FRIDA_PORT
    }

    fun setFridaPort(port: Int): Boolean {
        if (port !in 1..65535) return false
        return store.putIntSync(KEY_FRIDA_PORT, port)
    }

    fun getProxyPort(): Int {
        val raw = store.getInt(KEY_PROXY_PORT, DEFAULT_PROXY_PORT)
        return if (raw in 1..65535) raw else DEFAULT_PROXY_PORT
    }

    fun setProxyPort(port: Int): Boolean {
        if (port !in 1..65535) return false
        return store.putIntSync(KEY_PROXY_PORT, port)
    }

    fun isAutoGlobalProxyEnabled(): Boolean =
        store.getBoolean(KEY_AUTO_GLOBAL_PROXY, DEFAULT_AUTO_GLOBAL_PROXY)

    fun setAutoGlobalProxy(enabled: Boolean): Boolean =
        store.putBooleanSync(KEY_AUTO_GLOBAL_PROXY, enabled)

    fun isKernelSuPersistCaEnabled(): Boolean =
        store.getBoolean(KEY_KSU_PERSIST_CA, DEFAULT_KSU_PERSIST_CA)

    fun setKernelSuPersistCa(enabled: Boolean): Boolean =
        store.putBooleanSync(KEY_KSU_PERSIST_CA, enabled)

    companion object {
        const val PREFS_NAME = "fridascope_settings"
        const val KEY_AVOID_ROOT_DETECTION = "avoid_root_detection"
        const val DEFAULT_AVOID_ROOT_DETECTION = true
        const val KEY_CAPTURE_NETWORK_BODIES = "capture_network_bodies"
        const val DEFAULT_CAPTURE_NETWORK_BODIES = true
        const val KEY_FRIDA_PORT = "frida_port"
        const val DEFAULT_FRIDA_PORT = 27042
        const val KEY_PROXY_PORT = "local_proxy_port"
        const val DEFAULT_PROXY_PORT = 8888
        const val KEY_AUTO_GLOBAL_PROXY = "auto_global_proxy"
        const val DEFAULT_AUTO_GLOBAL_PROXY = false
        const val KEY_KSU_PERSIST_CA = "ksu_persist_ca"
        const val DEFAULT_KSU_PERSIST_CA = true

        fun parseValidPort(raw: String): Int? =
            raw.trim().toIntOrNull()?.takeIf { it in 1..65535 }
    }
}

/**
 * Resolves the effective root-detection avoidance flag for a new trace session:
 * an explicit one-shot override (such as a debug automation intent extra) wins
 * without mutating the persisted user preference.
 */
fun resolveEffectiveAvoidRootDetection(
    persistedPreference: Boolean,
    oneShotOverride: Boolean?,
): Boolean = oneShotOverride ?: persistedPreference

/**
 * Resolves the transparent "Avoid root: ON" badge state in [com.fridascope.app.ui.LiveReportScreen]
 * using the canonical precedence:
 * 1. Viewing a saved session -> `viewingSaved.avoidRootDetection`
 * 2. Active or completed live session (`engineState.sessionId != null`) -> `engineState.avoidRootDetection`
 * 3. Idle before first session -> current persisted user preference (`preferenceValue`)
 */
fun resolveDisplayedAvoidRootDetection(
    viewingSaved: SessionReport?,
    engineState: EngineSnapshot,
    preferenceValue: Boolean,
): Boolean = when {
    viewingSaved != null -> viewingSaved.avoidRootDetection
    engineState.sessionId != null -> engineState.avoidRootDetection
    else -> preferenceValue
}
