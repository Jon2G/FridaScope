package com.fridascope.app

import android.app.Application
import android.graphics.Bitmap
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.fridascope.engine.TraceEngine
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.SessionMetadata
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.redaction.RedactingLogger
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

class FridaScopeViewModel(application: Application) : AndroidViewModel(application) {
    private val logger = RedactingLogger { level, tag, redactedMessage ->
        when (level) {
            "ERROR" -> Log.e(tag, redactedMessage)
            "WARN" -> Log.w(tag, redactedMessage)
            else -> Log.i(tag, redactedMessage)
        }
    }

    private val catalogRepository = AppCatalogRepository(application)
    private val sessionStore = SessionStore(File(application.filesDir, "sessions"))

    private val engine = TraceEngine(
        sessionStore = sessionStore,
        logger = logger,
        mode = "standalone",
    )

    val engineState: StateFlow<EngineSnapshot> = engine.state

    private val _serverStatus = MutableStateFlow("Checking 127.0.0.1:27042...")
    val serverStatus: StateFlow<String> = _serverStatus.asStateFlow()

    private val _serverHealthy = MutableStateFlow<Boolean?>(null)
    val serverHealthy: StateFlow<Boolean?> = _serverHealthy.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _isLoadingApps = MutableStateFlow(true)
    val isLoadingApps: StateFlow<Boolean> = _isLoadingApps.asStateFlow()

    private val _recentPackages = MutableStateFlow<List<String>>(emptyList())
    val recentPackages: StateFlow<List<String>> = _recentPackages.asStateFlow()

    private val _runningPids = MutableStateFlow<Map<String, Int>>(emptyMap())
    val runningPids: StateFlow<Map<String, Int>> = _runningPids.asStateFlow()

    private val _appSearchQuery = MutableStateFlow("")
    val appSearchQuery: StateFlow<String> = _appSearchQuery.asStateFlow()

    private val _appFilterMode = MutableStateFlow(AppFilterMode.USER)
    val appFilterMode: StateFlow<AppFilterMode> = _appFilterMode.asStateFlow()

    private val _selectedPackage = MutableStateFlow("com.fridascope.fixture")
    val selectedPackage: StateFlow<String> = _selectedPackage.asStateFlow()

    private val _selectedMode = MutableStateFlow(AttachMode.SPAWN)
    val selectedMode: StateFlow<AttachMode> = _selectedMode.asStateFlow()

    private val _selectedProfiles = MutableStateFlow<Set<HookProfile>>(HookProfile.ALL)
    val selectedProfiles: StateFlow<Set<HookProfile>> = _selectedProfiles.asStateFlow()

    private val _reportFilter = MutableStateFlow(LiveReportUiFilter())
    val reportFilter: StateFlow<LiveReportUiFilter> = _reportFilter.asStateFlow()

    private val _frozenSnapshot = MutableStateFlow<EngineSnapshot?>(null)

    val displayedLiveSnapshot: StateFlow<DisplayedLiveSnapshot> = combine(
        engine.state,
        _reportFilter,
        _frozenSnapshot,
    ) { live, filter, frozen ->
        resolveDisplayedLiveSnapshot(
            liveSnapshot = live,
            paused = filter.paused,
            frozenSnapshot = frozen,
        )
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.Eagerly,
        initialValue = DisplayedLiveSnapshot(),
    )

    private val _savedSessions = MutableStateFlow<List<SessionMetadata>>(emptyList())
    val savedSessions: StateFlow<List<SessionMetadata>> = _savedSessions.asStateFlow()

    private val _viewingSavedSession = MutableStateFlow<SessionReport?>(null)
    val viewingSavedSession: StateFlow<SessionReport?> = _viewingSavedSession.asStateFlow()

    init {
        _recentPackages.value = catalogRepository.loadRecents()
        refreshInstalledApps()
        refreshSavedSessions()
        checkServerHealth()

        viewModelScope.launch {
            var lastStatus: TraceStatus? = null
            engine.state.collect { snap ->
                if (lastStatus != snap.status &&
                    (snap.status == TraceStatus.STOPPED || snap.status == TraceStatus.ERROR)
                ) {
                    // Surface detach/error signals immediately even if live UI was paused.
                    if (_reportFilter.value.paused) {
                        _frozenSnapshot.value = null
                        _reportFilter.value = _reportFilter.value.copy(paused = false)
                    }
                    if (snap.status == TraceStatus.STOPPED) {
                        refreshSavedSessions()
                    }
                }
                lastStatus = snap.status
            }
        }
    }

    fun refreshInstalledApps() {
        viewModelScope.launch {
            _isLoadingApps.value = true
            val apps = runCatching { catalogRepository.loadInstalledApps() }.getOrDefault(emptyList())
            _installedApps.value = apps
            _isLoadingApps.value = false
        }
    }

    fun refreshRunningProcesses() {
        viewModelScope.launch(Dispatchers.IO) {
            val result = engine.listRunningProcesses()
            result.onSuccess { processes ->
                _runningPids.value = mapRunningPids(processes)
            }
        }
    }

    fun checkServerHealth() {
        viewModelScope.launch(Dispatchers.IO) {
            _serverStatus.value = "Checking 127.0.0.1:27042..."
            val ver = engine.fridaVersion().getOrElse { "JNI error: ${it.message}" }
            val ping = engine.pingServer()
            ping.fold(
                onSuccess = { info ->
                    _serverHealthy.value = true
                    _serverStatus.value = "frida-core $ver | $info"
                    engine.listRunningProcesses().onSuccess { processes ->
                        _runningPids.value = mapRunningPids(processes)
                    }
                },
                onFailure = { err ->
                    _serverHealthy.value = false
                    _serverStatus.value = "frida-core $ver | ${err.message}"
                    _runningPids.value = emptyMap()
                },
            )
        }
    }

    fun getCachedIcon(packageName: String): Bitmap? = catalogRepository.getCachedIcon(packageName)

    suspend fun loadAppIcon(packageName: String): Bitmap? = catalogRepository.loadAppIcon(packageName)

    fun updateAppSearchQuery(query: String) {
        _appSearchQuery.value = query
    }

    fun selectAppFilterMode(mode: AppFilterMode) {
        _appFilterMode.value = mode
    }

    fun selectPackage(packageName: String) {
        _selectedPackage.value = packageName.trim()
    }

    fun selectAppForTrace(packageName: String) {
        val trimmed = packageName.trim()
        if (trimmed.isEmpty()) return
        val previous = _selectedPackage.value
        _selectedPackage.value = trimmed
        _recentPackages.value = catalogRepository.recordRecent(trimmed)
        _viewingSavedSession.value = null
        if (previous != trimmed) {
            _frozenSnapshot.value = null
            _reportFilter.update { it.copy(paused = false, clearedCountMap = emptyMap()) }
        }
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

    fun startTrace() {
        val pkg = _selectedPackage.value.trim()
        if (pkg.isEmpty()) return
        val mode = _selectedMode.value
        val profiles = _selectedProfiles.value

        _viewingSavedSession.value = null
        _frozenSnapshot.value = null
        _reportFilter.update { it.copy(paused = false, clearedCountMap = emptyMap()) }
        _recentPackages.value = catalogRepository.recordRecent(pkg)

        viewModelScope.launch(Dispatchers.IO) {
            engine.startTrace(
                packageName = pkg,
                attachMode = mode,
                profiles = profiles,
            )
            engine.listRunningProcesses().onSuccess { processes ->
                _runningPids.value = mapRunningPids(processes)
            }
        }
    }

    fun stopTrace() {
        _frozenSnapshot.value = null
        _reportFilter.update { it.copy(paused = false) }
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
            _savedSessions.value = engine.listSavedSessions()
        }
    }

    fun togglePause() {
        if (_viewingSavedSession.value != null) return
        val currentlyPaused = _reportFilter.value.paused
        if (currentlyPaused) {
            _frozenSnapshot.value = null
            _reportFilter.update { it.copy(paused = false) }
        } else if (engine.state.value.status == TraceStatus.RUNNING) {
            _frozenSnapshot.value = engine.state.value
            _reportFilter.update { it.copy(paused = true) }
        }
    }

    fun toggleCategoryFilter(category: String) {
        val normalized = category.trim().lowercase(Locale.US)
        if (normalized.isEmpty()) return
        _reportFilter.update { current ->
            val updated = if (normalized in current.selectedCategories) {
                current.selectedCategories - normalized
            } else {
                current.selectedCategories + normalized
            }
            current.copy(selectedCategories = updated)
        }
    }

    fun clearCategoryFilters() {
        _reportFilter.update { it.copy(selectedCategories = emptySet()) }
    }

    fun updateReportSearchQuery(query: String) {
        _reportFilter.update { it.copy(searchQuery = query) }
    }

    fun clearVisibleEvents() {
        val sourceEvents = _viewingSavedSession.value?.events
            ?: displayedLiveSnapshot.value.events
        val baseline = buildClearBaseline(sourceEvents)
        _reportFilter.update { it.copy(clearedCountMap = baseline) }
    }

    fun refreshSavedSessions() {
        viewModelScope.launch(Dispatchers.IO) {
            _savedSessions.value = runCatching { engine.listSavedSessions() }.getOrDefault(emptyList())
        }
    }

    fun openSavedSession(sessionId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val report = runCatching { engine.loadSavedSession(sessionId) }.getOrNull()
            if (report != null) {
                _viewingSavedSession.value = report
                _frozenSnapshot.value = null
                _reportFilter.value = LiveReportUiFilter()
            }
        }
    }

    fun exitSavedSession() {
        _viewingSavedSession.value = null
        _reportFilter.update { it.copy(clearedCountMap = emptyMap()) }
    }

    suspend fun resolveExportJson(sessionId: String? = null): String? = withContext(Dispatchers.IO) {
        when {
            !sessionId.isNullOrBlank() -> engine.exportSessionJson(sessionId)
            _viewingSavedSession.value != null -> engine.exportSessionJson(_viewingSavedSession.value!!.sessionId)
            else -> engine.exportReportJson()
        }
    }

    fun suggestedExportFileName(sessionId: String? = null): String {
        val meta = sessionId?.let { id -> _savedSessions.value.firstOrNull { it.sessionId == id } }
        val viewed = _viewingSavedSession.value
        val snap = engine.state.value

        val rawPkg = when {
            meta != null -> meta.packageName
            viewed != null -> viewed.packageName
            snap.packageName.isNotBlank() -> snap.packageName
            else -> _selectedPackage.value
        }.ifBlank { "session" }

        val rawSid = when {
            !sessionId.isNullOrBlank() -> sessionId
            viewed != null -> viewed.sessionId
            else -> snap.sessionId ?: "report"
        }

        val safePkg = rawPkg.replace(Regex("[^A-Za-z0-9._-]"), "_")
        val shortSid = rawSid.take(8).replace(Regex("[^A-Za-z0-9_-]"), "")
        return "fridascope-$safePkg-$shortSid.json"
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
