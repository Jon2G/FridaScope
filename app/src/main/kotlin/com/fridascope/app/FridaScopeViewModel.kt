package com.fridascope.app

import android.app.Application
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.fridascope.engine.TraceEngine
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.redaction.RedactingLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.io.File

class FridaScopeViewModel(application: Application) : AndroidViewModel(application) {
    private val logger = RedactingLogger { level, tag, redactedMessage ->
        when (level) {
            "ERROR" -> Log.e(tag, redactedMessage)
            "WARN" -> Log.w(tag, redactedMessage)
            else -> Log.i(tag, redactedMessage)
        }
    }

    private val sessionStore = SessionStore(File(application.filesDir, "sessions"))

    private val engine = TraceEngine(
        sessionStore = sessionStore,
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

    private val _selectedProfiles = MutableStateFlow<Set<HookProfile>>(HookProfile.ALL)
    val selectedProfiles: StateFlow<Set<HookProfile>> = _selectedProfiles.asStateFlow()

    fun selectPackage(packageName: String) {
        _selectedPackage.value = packageName.trim()
    }

    fun selectAttachMode(mode: AttachMode) {
        _selectedMode.value = mode
    }

    fun toggleProfile(profile: HookProfile) {
        _selectedProfiles.update { current ->
            val updated = if (profile in current) {
                if (current.size <= 1) return@update current
                current - profile
            } else {
                current + profile
            }
            orderedProfiles(updated)
        }
    }

    fun selectProfiles(profiles: Set<HookProfile>) {
        if (profiles.isEmpty()) return
        _selectedProfiles.value = orderedProfiles(profiles)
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
        val profiles = _selectedProfiles.value
        viewModelScope.launch(Dispatchers.IO) {
            engine.startTrace(
                packageName = pkg,
                attachMode = mode,
                profiles = profiles,
            )
        }
    }

    fun stopTrace() {
        viewModelScope.launch(Dispatchers.IO) {
            val report = engine.stopTrace()
            if (report != null) {
                val savedFile = engine.state.value.persistedSessionPath?.let { File(it).name }
                val savedSuffix = if (savedFile != null) ", saved=$savedFile" else ""
                logger.info(
                    "FridaScopeUI",
                    "Stopped session ${report.sessionId}: ${report.events.size} unique events, ${report.detections.size} detections$savedSuffix"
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

    private fun orderedProfiles(profiles: Set<HookProfile>): Set<HookProfile> =
        HookProfile.entries.filterTo(LinkedHashSet()) { it in profiles }
}
