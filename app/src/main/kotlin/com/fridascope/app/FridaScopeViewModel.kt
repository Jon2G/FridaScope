package com.fridascope.app

import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.fridascope.engine.TraceEngine
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.redaction.RedactingLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

class FridaScopeViewModel : ViewModel() {
    private val logger = RedactingLogger { level, tag, redactedMessage ->
        when (level) {
            "ERROR" -> Log.e(tag, redactedMessage)
            "WARN" -> Log.w(tag, redactedMessage)
            else -> Log.i(tag, redactedMessage)
        }
    }

    private val engine = TraceEngine(
        logger = logger,
        mode = "standalone",
    )

    val engineState: StateFlow<EngineSnapshot> = engine.state

    private val _serverStatus = MutableStateFlow("Not checked")
    val serverStatus: StateFlow<String> = _serverStatus.asStateFlow()

    private val _selectedPackage = MutableStateFlow("com.fridascope.fixture")
    val selectedPackage: StateFlow<String> = _selectedPackage.asStateFlow()

    private val _selectedMode = MutableStateFlow(AttachMode.SPAWN)
    val selectedMode: StateFlow<AttachMode> = _selectedMode.asStateFlow()

    fun selectPackage(packageName: String) {
        _selectedPackage.value = packageName.trim()
    }

    fun selectAttachMode(mode: AttachMode) {
        _selectedMode.value = mode
    }

    fun checkServerHealth() {
        viewModelScope.launch(Dispatchers.IO) {
            _serverStatus.value = "Checking 127.0.0.1:27042..."
            val ver = engine.fridaVersion().getOrElse { "JNI error: ${it.message}" }
            val ping = engine.pingServer()
            _serverStatus.value = ping.fold(
                onSuccess = { info -> "frida-core $ver | server $info" },
                onFailure = { err -> "frida-core $ver | error: ${err.message}" },
            )
        }
    }

    fun startTrace() {
        val pkg = _selectedPackage.value.trim()
        val mode = _selectedMode.value
        viewModelScope.launch(Dispatchers.IO) {
            engine.startTrace(
                packageName = pkg,
                attachMode = mode,
                profile = HookProfile.BASIC,
            )
        }
    }

    fun stopTrace() {
        viewModelScope.launch(Dispatchers.IO) {
            val report = engine.stopTrace()
            if (report != null) {
                logger.info(
                    "FridaScopeUI",
                    "Stopped session ${report.sessionId}: ${report.events.size} unique events, ${report.detections.size} detections"
                )
            }
        }
    }

    override fun onCleared() {
        // Offload blocking native teardown off Android's main thread to avoid ANRs.
        Thread({ runCatching { engine.stopTrace() } }, "fridascope-vm-cleanup").apply {
            isDaemon = true
            start()
        }
        super.onCleared()
    }
}
