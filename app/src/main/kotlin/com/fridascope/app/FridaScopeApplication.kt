package com.fridascope.app

import android.app.Application
import android.util.Log
import com.fridascope.engine.TraceEngine
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.redaction.RedactingLogger
import java.io.File

/**
 * Application-scoped holder for the singleton [TraceEngine] so live standalone
 * traces survive activity backgrounding, configuration changes, screen lock/Doze,
 * and notification Stop actions cleanly.
 */
class FridaScopeApplication : Application() {
    val logger: RedactingLogger = RedactingLogger { level, tag, redactedMessage ->
        when (level) {
            "ERROR" -> Log.e(tag, redactedMessage)
            "WARN" -> Log.w(tag, redactedMessage)
            else -> Log.i(tag, redactedMessage)
        }
    }

    val sessionStore: SessionStore by lazy {
        SessionStore(File(filesDir, "sessions"))
    }

    val traceEngine: TraceEngine by lazy {
        TraceEngine(
            sessionStore = sessionStore,
            logger = logger,
            mode = "standalone",
        )
    }
}
