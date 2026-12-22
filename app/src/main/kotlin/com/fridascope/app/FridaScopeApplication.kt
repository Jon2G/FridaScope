package com.fridascope.app

import android.app.Application
import android.util.Log
import com.fridascope.app.ssl.AndroidProxySettingsController
import com.fridascope.app.ssl.RootShellRunner
import com.fridascope.app.ssl.SslCertInstallManager
import com.fridascope.app.ssl.SslRestoreStateStore
import com.fridascope.app.ssl.SuRootShellRunner
import com.fridascope.app.storage.SqlitePayloadStore
import com.fridascope.engine.TraceEngine
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareStore
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.proxy.LocalHttpProxy
import com.fridascope.engine.ssl.LocalCaStore
import com.fridascope.engine.text.EngineLogger
import java.io.File

/**
 * Application-scoped holder for the singleton [TraceEngine] and local SSL/proxy
 * services so live standalone traces and local inspection proxy sessions survive
 * activity backgrounding, configuration changes, screen lock/Doze, and
 * notification Stop actions cleanly.
 */
class FridaScopeApplication : Application() {
    val logger: EngineLogger = EngineLogger { level, tag, message ->
        when (level) {
            "ERROR" -> Log.e(tag, message)
            "WARN" -> Log.w(tag, message)
            else -> Log.i(tag, message)
        }
    }

    val payloadStore: SqlitePayloadStore by lazy {
        SqlitePayloadStore(this)
    }

    val sessionStore: SessionStore by lazy {
        SessionStore(
            sessionsDir = File(filesDir, "sessions"),
            onSessionPruned = { prunedSessionId ->
                runCatching { payloadStore.deleteSessionBodies(prunedSessionId) }
            },
        )
    }

    val codeShareStore: CodeShareStore by lazy {
        CodeShareStore(File(filesDir, "codeshare"))
    }

    val codeShareClient: CodeShareClient by lazy {
        CodeShareClient()
    }

    val localCaStore: LocalCaStore by lazy {
        LocalCaStore(File(filesDir, "ssl"))
    }

    val sslRestoreStateStore: SslRestoreStateStore by lazy {
        SslRestoreStateStore(File(filesDir, "ssl"))
    }

    val rootShellRunner: RootShellRunner by lazy {
        SuRootShellRunner()
    }

    val sslCertInstallManager: SslCertInstallManager by lazy {
        SslCertInstallManager(rootShell = rootShellRunner)
    }

    val proxySettingsController: AndroidProxySettingsController by lazy {
        AndroidProxySettingsController(rootShell = rootShellRunner)
    }

    val traceEngine: TraceEngine by lazy {
        TraceEngine(
            sessionStore = sessionStore,
            payloadStore = payloadStore,
            logger = logger,
            mode = "standalone",
        )
    }

    val localHttpProxy: LocalHttpProxy by lazy {
        val prefs = AppPreferences(this)
        LocalHttpProxy(
            caProvider = { localCaStore.load() },
            onExchange = { exchange -> traceEngine.ingestProxyExchange(exchange) },
            captureBodiesProvider = { prefs.isCaptureNetworkBodiesEnabled() },
            logger = logger,
        )
    }

    /**
     * Application-scoped ownership tracking for Android's global `http_proxy` setting so
     * activity destruction/recreation never forgets that FridaScope applied the proxy.
     */
    @Volatile
    var appliedGlobalProxyByApp: Boolean = false

    @Volatile
    var appliedGlobalProxyEndpoint: String? = null

    /**
     * Broadcast action sent by `pc-cli` / `fridascope-mcp` over ADB after out-of-band
     * device state mutations (frida-server start/stop, global proxy clear, SSL restore)
     * so the live Android UI immediately refreshes to match device state.
     */
    companion object {
        const val ACTION_REFRESH_STATE = "com.fridascope.app.action.REFRESH_STATE"
    }
}
