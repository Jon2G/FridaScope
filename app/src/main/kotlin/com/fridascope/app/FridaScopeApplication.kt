package com.fridascope.app

import android.app.Application
import android.util.Log
import com.fridascope.app.storage.SqlitePayloadStore
import com.fridascope.engine.TraceEngine
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareStore
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.text.EngineLogger
import java.io.File

/**
 * Application-scoped holder for the singleton [TraceEngine] so live standalone
 * traces survive activity backgrounding, configuration changes, screen lock/Doze,
 * and notification Stop actions cleanly.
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

    val traceEngine: TraceEngine by lazy {
        TraceEngine(
            sessionStore = sessionStore,
            payloadStore = payloadStore,
            logger = logger,
            mode = "standalone",
        )
    }
}
