package com.fridascope.app

import android.app.Application
import android.content.Intent
import android.graphics.Bitmap
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.fridascope.app.root.RootFridaServerManager
import com.fridascope.app.root.ServerDiagnostics
import com.fridascope.app.root.ServerHealthKind
import com.fridascope.app.service.TraceForegroundService
import com.fridascope.app.ssl.SslEnvironmentStatus
import com.fridascope.app.ssl.SslRestoreState
import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareSummary
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.SessionMetadata
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.SessionStorageStats
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.persistence.StoredPayload
import com.fridascope.engine.proxy.ProxySnapshot
import com.fridascope.engine.proxy.ProxyStatus
import com.fridascope.engine.ssl.CaCertificateInfo
import com.fridascope.engine.ssl.LocalCaGenerator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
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
    private val app = application as FridaScopeApplication
    private val logger = app.logger
    private val engine = app.traceEngine
    private val codeShareStore = app.codeShareStore
    private val codeShareClient = app.codeShareClient
    private val localCaStore = app.localCaStore
    private val sslRestoreStateStore = app.sslRestoreStateStore
    private val sslCertInstallManager = app.sslCertInstallManager
    private val proxySettingsController = app.proxySettingsController
    private val localHttpProxy = app.localHttpProxy

    private val catalogRepository = AppCatalogRepository(application)
    private val appPreferences = AppPreferences(application)
    private val rootServerManager = RootFridaServerManager(
        engine = engine,
        logger = logger,
    )

    val engineState: StateFlow<EngineSnapshot> = engine.state

    private val _serverDiagnostics = MutableStateFlow<ServerDiagnostics?>(null)
    val serverDiagnostics: StateFlow<ServerDiagnostics?> = _serverDiagnostics.asStateFlow()

    private val _serverActionInProgress = MutableStateFlow<String?>(null)
    val serverActionInProgress: StateFlow<String?> = _serverActionInProgress.asStateFlow()

    private val _fridaPort = MutableStateFlow(appPreferences.getFridaPort())
    val fridaPort: StateFlow<Int> = _fridaPort.asStateFlow()

    private fun fridaAddress(): String = "127.0.0.1:${_fridaPort.value}"

    private val _serverStatus = MutableStateFlow("Checking 127.0.0.1:${appPreferences.getFridaPort()}...")
    val serverStatus: StateFlow<String> = _serverStatus.asStateFlow()

    private val _serverHealthy = MutableStateFlow<Boolean?>(null)
    val serverHealthy: StateFlow<Boolean?> = _serverHealthy.asStateFlow()

    private val _installedApps = MutableStateFlow<List<InstalledAppInfo>>(emptyList())
    val installedApps: StateFlow<List<InstalledAppInfo>> = _installedApps.asStateFlow()

    private val _isLoadingApps = MutableStateFlow(true)
    val isLoadingApps: StateFlow<Boolean> = _isLoadingApps.asStateFlow()

    private val _isRefreshingApps = MutableStateFlow(false)
    val isRefreshingApps: StateFlow<Boolean> = _isRefreshingApps.asStateFlow()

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

    private val _avoidRootDetection = MutableStateFlow(appPreferences.isAvoidRootDetectionEnabled())
    val avoidRootDetection: StateFlow<Boolean> = _avoidRootDetection.asStateFlow()

    private val _captureNetworkBodies = MutableStateFlow(appPreferences.isCaptureNetworkBodiesEnabled())
    val captureNetworkBodies: StateFlow<Boolean> = _captureNetworkBodies.asStateFlow()

    private val _selectedEventDetail = MutableStateFlow<SelectedEventDetail?>(null)
    val selectedEventDetail: StateFlow<SelectedEventDetail?> = _selectedEventDetail.asStateFlow()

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

    private val _sessionStorageStats = MutableStateFlow<SessionStorageStats?>(null)
    val sessionStorageStats: StateFlow<SessionStorageStats?> = _sessionStorageStats.asStateFlow()

    private val _viewingSavedSession = MutableStateFlow<SessionReport?>(null)
    val viewingSavedSession: StateFlow<SessionReport?> = _viewingSavedSession.asStateFlow()

    private val _codeShareLibrary = MutableStateFlow<List<CachedCodeShareScript>>(emptyList())
    val codeShareLibrary: StateFlow<List<CachedCodeShareScript>> = _codeShareLibrary.asStateFlow()

    private val _codeShareSearchQuery = MutableStateFlow("")
    val codeShareSearchQuery: StateFlow<String> = _codeShareSearchQuery.asStateFlow()

    private val _codeShareSearchResults = MutableStateFlow<List<CodeShareSummary>>(emptyList())
    val codeShareSearchResults: StateFlow<List<CodeShareSummary>> = _codeShareSearchResults.asStateFlow()

    private val _codeShareSearching = MutableStateFlow(false)
    val codeShareSearching: StateFlow<Boolean> = _codeShareSearching.asStateFlow()

    private val _codeShareBusySlug = MutableStateFlow<String?>(null)
    val codeShareBusySlug: StateFlow<String?> = _codeShareBusySlug.asStateFlow()

    private val _codeShareError = MutableStateFlow<String?>(null)
    val codeShareError: StateFlow<String?> = _codeShareError.asStateFlow()

    private val _codeShareStatusMessage = MutableStateFlow<String?>(null)
    val codeShareStatusMessage: StateFlow<String?> = _codeShareStatusMessage.asStateFlow()

    private val _codeSharePreviewScript = MutableStateFlow<CachedCodeShareScript?>(null)
    val codeSharePreviewScript: StateFlow<CachedCodeShareScript?> = _codeSharePreviewScript.asStateFlow()

    private val _caInfo = MutableStateFlow<CaCertificateInfo?>(null)
    val caInfo: StateFlow<CaCertificateInfo?> = _caInfo.asStateFlow()

    private val _sslEnvStatus = MutableStateFlow<SslEnvironmentStatus?>(null)
    val sslEnvStatus: StateFlow<SslEnvironmentStatus?> = _sslEnvStatus.asStateFlow()

    private val _sslRestoreState = MutableStateFlow(sslRestoreStateStore.load())
    val sslRestoreState: StateFlow<SslRestoreState> = _sslRestoreState.asStateFlow()

    private val _sslBusyAction = MutableStateFlow<String?>(null)
    val sslBusyAction: StateFlow<String?> = _sslBusyAction.asStateFlow()

    private val _sslMessage = MutableStateFlow<String?>(null)
    val sslMessage: StateFlow<String?> = _sslMessage.asStateFlow()

    val proxyState: StateFlow<ProxySnapshot> = localHttpProxy.state

    private val _proxyPort = MutableStateFlow(appPreferences.getProxyPort())
    val proxyPort: StateFlow<Int> = _proxyPort.asStateFlow()

    private val _autoGlobalProxy = MutableStateFlow(appPreferences.isAutoGlobalProxyEnabled())
    val autoGlobalProxy: StateFlow<Boolean> = _autoGlobalProxy.asStateFlow()

    private val _kernelSuPersistCa = MutableStateFlow(appPreferences.isKernelSuPersistCaEnabled())
    val kernelSuPersistCa: StateFlow<Boolean> = _kernelSuPersistCa.asStateFlow()

    private val _activeGlobalHttpProxy = MutableStateFlow<String?>(null)
    val activeGlobalHttpProxy: StateFlow<String?> = _activeGlobalHttpProxy.asStateFlow()

    private var codeShareSearchLoadedOnce = false

    init {
        _recentPackages.value = catalogRepository.loadRecents()
        val livePkg = engine.state.value.packageName
        if (livePkg.isNotBlank()) {
            _selectedPackage.value = livePkg
        }
        refreshCodeShareLibrary()
        refreshInstalledApps()
        refreshSavedSessions()
        checkServerHealth()
        refreshSslStatus()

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
                        if (!snap.lastError.isNullOrBlank()) {
                            checkServerHealth()
                        }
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

    fun pullRefreshApps() {
        if (_isRefreshingApps.value) return
        viewModelScope.launch {
            _isRefreshingApps.value = true
            try {
                val appsDeferred = async {
                    runCatching { catalogRepository.loadInstalledApps() }.getOrNull()
                }
                val pidsDeferred = async(Dispatchers.IO) {
                    engine.listRunningProcesses(fridaAddress()).getOrNull()
                }
                appsDeferred.await()?.let { apps ->
                    _installedApps.value = apps
                }
                pidsDeferred.await()?.let { processes ->
                    _runningPids.value = mapRunningPids(processes)
                }
            } finally {
                _isRefreshingApps.value = false
                _isLoadingApps.value = false
            }
        }
    }

    fun refreshRunningProcesses() {
        viewModelScope.launch(Dispatchers.IO) {
            val result = engine.listRunningProcesses(fridaAddress())
            result.onSuccess { processes ->
                _runningPids.value = mapRunningPids(processes)
            }
        }
    }

    fun checkServerHealth() {
        if (_serverActionInProgress.value != null) return
        val port = _fridaPort.value
        viewModelScope.launch(Dispatchers.IO) {
            _serverActionInProgress.value = "Checking..."
            _serverStatus.value = "Checking 127.0.0.1:$port..."
            try {
                val diagnostics = rootServerManager.diagnose(port)
                applyServerDiagnostics(diagnostics)
            } finally {
                _serverActionInProgress.value = null
            }
        }
    }

    fun startFridaServer() {
        if (_serverActionInProgress.value != null) return
        val port = _fridaPort.value
        viewModelScope.launch(Dispatchers.IO) {
            _serverActionInProgress.value = "Starting..."
            _serverStatus.value = "Starting frida-server on 127.0.0.1:$port..."
            try {
                val diagnostics = rootServerManager.startLoopbackServer(port)
                applyServerDiagnostics(diagnostics)
            } finally {
                _serverActionInProgress.value = null
            }
        }
    }

    fun stopFridaServer() {
        if (_serverActionInProgress.value != null) return
        val port = _fridaPort.value
        viewModelScope.launch(Dispatchers.IO) {
            _serverActionInProgress.value = "Stopping..."
            try {
                val activeStatus = engine.state.value.status
                if (activeStatus == TraceStatus.CONNECTING || activeStatus == TraceStatus.RUNNING) {
                    _serverStatus.value = "Stopping active trace before stopping frida-server..."
                    _frozenSnapshot.value = null
                    _reportFilter.update { it.copy(paused = false) }
                    runCatching { engine.stopTrace() }
                    reloadSavedSessionsLocked()
                }
                _serverStatus.value = "Stopping frida-server..."
                val diagnostics = rootServerManager.stopServer(port)
                applyServerDiagnostics(diagnostics)
            } finally {
                _serverActionInProgress.value = null
            }
        }
    }

    private fun applyServerDiagnostics(diagnostics: ServerDiagnostics) {
        _serverDiagnostics.value = diagnostics
        _serverStatus.value = diagnostics.detail
        _serverHealthy.value = diagnostics.kind == ServerHealthKind.RUNNING_LOOPBACK
        if (diagnostics.kind == ServerHealthKind.RUNNING_LOOPBACK) {
            engine.listRunningProcesses(fridaAddress()).onSuccess { processes ->
                _runningPids.value = mapRunningPids(processes)
            }
        } else {
            _runningPids.value = emptyMap()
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

    fun setAvoidRootDetection(enabled: Boolean) {
        appPreferences.setAvoidRootDetection(enabled)
        _avoidRootDetection.value = enabled
    }

    fun setCaptureNetworkBodies(enabled: Boolean) {
        appPreferences.setCaptureNetworkBodies(enabled)
        _captureNetworkBodies.value = enabled
    }

    fun setFridaPort(port: Int): Boolean {
        if (!appPreferences.setFridaPort(port)) return false
        _fridaPort.value = port
        checkServerHealth()
        return true
    }

    fun openEventDetail(sessionId: String?, event: TraceEvent) {
        _selectedEventDetail.value = SelectedEventDetail(sessionId = sessionId, event = event)
    }

    fun closeEventDetail() {
        _selectedEventDetail.value = null
    }

    suspend fun loadFullBody(sessionId: String, bodyId: String): StoredPayload? =
        withContext(Dispatchers.IO) {
            runCatching { engine.loadFullBody(sessionId, bodyId) }.getOrNull()
        }

    suspend fun hasStoredBodies(sessionId: String? = null): Boolean =
        withContext(Dispatchers.IO) {
            val effectiveSid = when {
                !sessionId.isNullOrBlank() -> sessionId
                _viewingSavedSession.value != null -> _viewingSavedSession.value?.sessionId
                else -> engine.state.value.sessionId
            }
            runCatching { engine.hasStoredBodies(effectiveSid) }.getOrDefault(false)
        }

    fun refreshCodeShareLibrary() {
        viewModelScope.launch(Dispatchers.IO) {
            _codeShareLibrary.value = runCatching { codeShareStore.listScripts() }.getOrDefault(emptyList())
        }
    }

    fun updateCodeShareSearchQuery(query: String) {
        _codeShareSearchQuery.value = query
    }

    fun clearCodeShareStatusMessage() {
        _codeShareStatusMessage.value = null
    }

    fun ensureInitialCodeShareBrowseLoaded() {
        if (codeShareSearchLoadedOnce || _codeShareSearching.value) return
        searchCodeShare("Popular")
    }

    fun searchCodeShare(query: String = _codeShareSearchQuery.value) {
        val trimmed = query.trim()
        viewModelScope.launch(Dispatchers.IO) {
            _codeShareSearching.value = true
            _codeShareError.value = null
            try {
                val result = if (trimmed.isEmpty() || trimmed.equals("Popular", ignoreCase = true)) {
                    codeShareClient.browsePopular(page = 1)
                } else {
                    codeShareClient.search(trimmed)
                }
                result.fold(
                    onSuccess = { list ->
                        codeShareSearchLoadedOnce = true
                        _codeShareSearchResults.value = list
                        if (list.isEmpty()) {
                            _codeShareError.value = "No CodeShare scripts matched \"$trimmed\"."
                        }
                    },
                    onFailure = { err ->
                        _codeShareError.value = err.message ?: "Failed to query codeshare.frida.re"
                    },
                )
            } finally {
                _codeShareSearching.value = false
            }
        }
    }

    fun fetchCodeShareScript(
        rawInput: String,
        enableImmediately: Boolean = true,
        openPreview: Boolean = false,
    ) {
        val parsed = CodeShareClient.parseSlug(rawInput)
        if (parsed == null) {
            _codeShareError.value = "Invalid CodeShare reference \"$rawInput\" (use owner/slug or CodeShare URL)"
            return
        }
        val slugKey = "${parsed.first}/${parsed.second}"
        viewModelScope.launch(Dispatchers.IO) {
            _codeShareBusySlug.value = slugKey
            _codeShareError.value = null
            try {
                val existing = codeShareStore.getScript(slugKey)
                val result = codeShareClient.fetchProject(parsed.first, parsed.second)
                result.fold(
                    onSuccess = { fetched ->
                        val effectiveEnabled = if (enableImmediately) true else (existing?.enabled ?: false)
                        val saved = fetched.copy(enabled = effectiveEnabled)
                        val updated = codeShareStore.saveScript(saved)
                        _codeShareLibrary.value = updated
                        if (openPreview) {
                            _codeSharePreviewScript.value = saved
                        } else {
                            val verb = if (effectiveEnabled) "Saved & enabled" else "Updated"
                            _codeShareStatusMessage.value = "$verb $slugKey"
                        }
                    },
                    onFailure = { err ->
                        val msg = err.message ?: "Failed to fetch $slugKey"
                        _codeShareError.value = msg
                        _codeShareStatusMessage.value = msg
                    },
                )
            } finally {
                if (_codeShareBusySlug.value == slugKey) {
                    _codeShareBusySlug.value = null
                }
            }
        }
    }

    fun toggleCodeShareEnabled(fullSlug: String, enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            val updated = codeShareStore.setEnabled(fullSlug, enabled)
            _codeShareLibrary.value = updated
            val currentPreview = _codeSharePreviewScript.value
            if (currentPreview != null && currentPreview.fullSlug.equals(fullSlug, ignoreCase = true)) {
                _codeSharePreviewScript.value = currentPreview.copy(enabled = enabled)
            }
            _codeShareStatusMessage.value = if (enabled) {
                "Enabled $fullSlug for next trace"
            } else {
                "Disabled $fullSlug"
            }
        }
    }

    fun deleteCodeShareScript(fullSlug: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val updated = codeShareStore.deleteScript(fullSlug)
            _codeShareLibrary.value = updated
            val currentPreview = _codeSharePreviewScript.value
            if (currentPreview != null && currentPreview.fullSlug.equals(fullSlug, ignoreCase = true)) {
                _codeSharePreviewScript.value = null
            }
            _codeShareStatusMessage.value = "Removed $fullSlug from library"
        }
    }

    fun inspectCachedCodeShareScript(script: CachedCodeShareScript) {
        _codeSharePreviewScript.value = script
    }

    fun inspectCodeShareSummary(summary: CodeShareSummary) {
        val cached = _codeShareLibrary.value.firstOrNull {
            it.fullSlug.equals(summary.fullSlug, ignoreCase = true)
        }
        if (cached != null) {
            _codeSharePreviewScript.value = cached
        } else {
            fetchCodeShareScript(
                rawInput = summary.fullSlug,
                enableImmediately = false,
                openPreview = true,
            )
        }
    }

    fun closeCodeSharePreview() {
        _codeSharePreviewScript.value = null
    }

    fun startTrace(
        avoidRootDetectionOverride: Boolean? = null,
        captureNetworkBodiesOverride: Boolean? = null,
        codeShareSlugsOverride: List<String>? = null,
    ) {
        val pkg = _selectedPackage.value.trim()
        if (pkg.isEmpty()) return
        val mode = _selectedMode.value
        val profiles = _selectedProfiles.value
        val avoidRoot = resolveEffectiveAvoidRootDetection(
            persistedPreference = _avoidRootDetection.value,
            oneShotOverride = avoidRootDetectionOverride,
        )
        val captureBodies = captureNetworkBodiesOverride ?: _captureNetworkBodies.value

        _viewingSavedSession.value = null
        _frozenSnapshot.value = null
        _reportFilter.update { it.copy(paused = false, clearedCountMap = emptyMap()) }
        _recentPackages.value = catalogRepository.recordRecent(pkg)

        TraceForegroundService.start(app, pkg)

        val addr = fridaAddress()
        viewModelScope.launch(Dispatchers.IO) {
            val activeCodeShare = if (codeShareSlugsOverride != null) {
                val resolved = ArrayList<CachedCodeShareScript>()
                for (rawSlug in codeShareSlugsOverride) {
                    val pair = CodeShareClient.parseSlug(rawSlug) ?: continue
                    val fullSlug = "${pair.first}/${pair.second}"
                    val cached = codeShareStore.getScript(fullSlug)
                    val script = cached ?: codeShareClient.fetchProject(pair.first, pair.second).getOrNull()?.let { fetched ->
                        val saved = fetched.copy(enabled = true)
                        _codeShareLibrary.value = codeShareStore.saveScript(saved)
                        saved
                    }
                    if (script != null) {
                        resolved.add(script)
                    }
                }
                resolved
            } else {
                codeShareStore.getEnabledScripts()
            }
            engine.startTrace(
                packageName = pkg,
                attachMode = mode,
                profiles = profiles,
                address = addr,
                avoidRootDetection = avoidRoot,
                captureNetworkBodies = captureBodies,
                codeShareScripts = activeCodeShare,
            )
            engine.listRunningProcesses(addr).onSuccess { processes ->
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
            reloadSavedSessionsLocked()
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
            reloadSavedSessionsLocked()
        }
    }

    fun deleteSavedSession(sessionId: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val deleted = runCatching { engine.deleteSavedSession(sessionId) }.getOrDefault(false)
            if (deleted && _viewingSavedSession.value?.sessionId == sessionId) {
                _viewingSavedSession.value = null
            }
            reloadSavedSessionsLocked()
        }
    }

    fun clearSavedSessions() {
        viewModelScope.launch(Dispatchers.IO) {
            runCatching { engine.clearSavedSessions() }
            _viewingSavedSession.value = null
            reloadSavedSessionsLocked()
        }
    }

    private fun reloadSavedSessionsLocked() {
        _savedSessions.value = runCatching { engine.listSavedSessions() }.getOrDefault(emptyList())
        _sessionStorageStats.value = runCatching { engine.sessionStorageStats() }.getOrNull()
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

    suspend fun resolveExportJson(
        sessionId: String? = null,
        includeFullBodies: Boolean = false,
    ): String? = withContext(Dispatchers.IO) {
        when {
            !sessionId.isNullOrBlank() -> engine.exportSessionJson(sessionId, includeFullBodies)
            _viewingSavedSession.value != null -> engine.exportSessionJson(
                _viewingSavedSession.value!!.sessionId,
                includeFullBodies,
            )
            else -> engine.exportReportJson(includeFullBodies)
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

    fun clearSslMessage() {
        _sslMessage.value = null
    }

    fun refreshSslStatus() {
        viewModelScope.launch(Dispatchers.IO) {
            refreshSslStatusBlocking()
        }
    }

    private fun refreshSslStatusBlocking() {
        val info = runCatching { localCaStore.inspect() }.getOrNull()
        _caInfo.value = info
        val env = runCatching { sslCertInstallManager.probeEnvironment(info) }.getOrNull()
        if (env != null) {
            if (env.rootAvailable) {
                val tracked = runCatching { sslRestoreStateStore.load() }.getOrDefault(SslRestoreState())
                if (!env.isSystemOverlayActive &&
                    !env.ksuModulePresent &&
                    env.detectedKsuCertFiles.isEmpty() &&
                    env.systemStoreStatus == com.fridascope.app.ssl.CertStoreStatus.NOT_INSTALLED &&
                    (tracked.installedSystemCerts.isNotEmpty() || tracked.systemTmpfsMountedByApp)
                ) {
                    runCatching {
                        sslRestoreStateStore.clearSystemCerts(tracked.installedSystemCerts, unmountedOverlay = true)
                    }
                }
                if (env.derStagingStatus == com.fridascope.app.ssl.StagingStatus.NOT_STAGED && tracked.stagedDerByApp) {
                    runCatching { sslRestoreStateStore.setStagedDerByApp(false) }
                }
                if (env.activeGlobalHttpProxy == null &&
                    localHttpProxy.state.value.status != ProxyStatus.RUNNING &&
                    tracked.hasRecordedPreviousProxy
                ) {
                    app.appliedGlobalProxyByApp = false
                    app.appliedGlobalProxyEndpoint = null
                    runCatching { sslRestoreStateStore.clearPreviousGlobalProxy() }
                }
            }
            _sslEnvStatus.value = env
            _activeGlobalHttpProxy.value = env.activeGlobalHttpProxy
                ?: runCatching { proxySettingsController.readGlobalProxy() }.getOrNull()
        } else {
            _activeGlobalHttpProxy.value = runCatching { proxySettingsController.readGlobalProxy() }.getOrNull()
        }
        _sslRestoreState.value = runCatching { sslRestoreStateStore.load() }.getOrDefault(SslRestoreState())
    }

    fun createOrReplaceCa(replace: Boolean) {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = if (replace) "Replacing local CA..." else "Creating local CA..."
            try {
                val created = runCatching {
                    if (replace) {
                        localCaStore.createOrReplace()
                    } else {
                        localCaStore.createIfMissing()
                    }
                }
                created.fold(
                    onSuccess = {
                        if (replace && localHttpProxy.state.value.status == ProxyStatus.RUNNING) {
                            localHttpProxy.invalidateCertificateCache()
                        }
                        refreshSslStatusBlocking()
                        val fileName = _caInfo.value?.androidCertFileName.orEmpty()
                        _sslMessage.value = if (replace) {
                            "Replaced local CA ($fileName). Re-install to certificate stores & re-stage DER."
                        } else {
                            "Local CA ready ($fileName)."
                        }
                    },
                    onFailure = { err ->
                        _sslMessage.value = "CA generation failed: ${err.message ?: err.javaClass.simpleName}"
                    },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun removeCa() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Removing local CA..."
            try {
                val snap = localHttpProxy.state.value
                val wasProxyRunning = snap.status == ProxyStatus.RUNNING
                val stoppedPort = snap.port
                if (wasProxyRunning) {
                    runCatching { localHttpProxy.stop() }
                }
                val currentGlobal = _activeGlobalHttpProxy.value
                    ?: if (!app.appliedGlobalProxyByApp && stoppedPort != null) {
                        runCatching { proxySettingsController.readGlobalProxy() }.getOrNull()
                    } else {
                        null
                    }
                var clearedGlobal = false
                if (shouldAutoClearGlobalProxyOnStop(
                        appliedByApp = app.appliedGlobalProxyByApp,
                        activeGlobalProxy = currentGlobal,
                        stoppedPort = stoppedPort,
                    )
                ) {
                    val clearResult = proxySettingsController.clearGlobalProxy()
                    app.appliedGlobalProxyByApp = false
                    app.appliedGlobalProxyEndpoint = null
                    clearedGlobal = clearResult.isSuccess
                }
                val removed = runCatching { localCaStore.remove() }.getOrDefault(false)
                refreshSslStatusBlocking()
                _sslMessage.value = buildString {
                    append(if (removed) "Removed local CA key & certificate." else "No local CA files were present.")
                    if (wasProxyRunning) append(" Stopped local proxy.")
                    if (clearedGlobal) append(" Cleared global HTTP proxy.")
                }
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun stageDerCert() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Staging DER certificate..."
            try {
                val info = localCaStore.inspect()
                if (info == null) {
                    _sslMessage.value = "Create a local CA first before staging DER."
                    return@launch
                }
                val result = sslCertInstallManager.stageDerCertificate(
                    sourceDerFile = localCaStore.certDerFile,
                    expectedDerSha256Hex = info.derSha256Hex,
                )
                if (result.isSuccess) {
                    runCatching { sslRestoreStateStore.setStagedDerByApp(true) }
                }
                refreshSslStatusBlocking()
                _sslMessage.value = result.fold(
                    onSuccess = { it },
                    onFailure = { it.message ?: "Failed to stage DER certificate" },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun removeStagedDerCert() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Removing staged DER..."
            try {
                val result = sslCertInstallManager.removeStagedDerCertificate()
                if (result.isSuccess) {
                    runCatching { sslRestoreStateStore.setStagedDerByApp(false) }
                }
                refreshSslStatusBlocking()
                _sslMessage.value = result.fold(
                    onSuccess = { it },
                    onFailure = { it.message ?: "Failed to remove staged DER certificate" },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    suspend fun buildUserCertInstallIntent(): Intent? =
        withContext(Dispatchers.IO) {
            val ca = runCatching { localCaStore.load() }.getOrNull() ?: return@withContext null
            val info = LocalCaGenerator.inspectCertificate(
                certificate = ca.certificate,
                certificateDer = ca.certificateDer,
                certificatePem = ca.certificatePem,
            )
            runCatching { sslRestoreStateStore.recordUserCertInstalled(info.androidCertFileName) }
            _sslRestoreState.value = runCatching { sslRestoreStateStore.load() }.getOrDefault(SslRestoreState())
            sslCertInstallManager.createUserInstallIntent(ca)
        }

    fun removeUserStoreCert() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Removing CA from user store..."
            try {
                val tracked = sslRestoreStateStore.load().installedUserCerts
                val activeName = localCaStore.inspect()?.androidCertFileName
                val targets = (tracked + listOfNotNull(activeName)).distinct()
                if (targets.isEmpty()) {
                    _sslMessage.value = "No active or tracked user CA certificates to remove."
                    return@launch
                }
                val result = sslCertInstallManager.removeMultipleFromUserStoreRoot(targets)
                if (result.isSuccess) {
                    runCatching { sslRestoreStateStore.clearUserCerts(targets) }
                }
                refreshSslStatusBlocking()
                _sslMessage.value = result.fold(
                    onSuccess = { it },
                    onFailure = { it.message ?: "Failed to remove CA from user store" },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun installSystemStoreCert() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Installing CA to system/APEX store..."
            try {
                val info = localCaStore.inspect()
                if (info == null) {
                    _sslMessage.value = "Create a local CA first before installing to system store."
                    return@launch
                }
                val preEnv = runCatching { sslCertInstallManager.probeEnvironment(info) }.getOrNull()
                val alreadyMountedTmpfs = preEnv?.isSystemOverlayActive == true
                val result = sslCertInstallManager.installToSystemStore(
                    sourcePemFile = localCaStore.certPemFile,
                    certFileName = info.androidCertFileName,
                    persistKernelSuModule = _kernelSuPersistCa.value,
                )
                if (result.isSuccess) {
                    runCatching {
                        sslRestoreStateStore.recordSystemCertInstalled(
                            certFileName = info.androidCertFileName,
                            mountedTmpfsByApp = !alreadyMountedTmpfs,
                        )
                    }
                }
                refreshSslStatusBlocking()
                _sslMessage.value = result.fold(
                    onSuccess = { it },
                    onFailure = { it.message ?: "Failed to install CA to system store" },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun removeSystemStoreCert() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Restoring stock system/APEX CA store..."
            try {
                val preEnv = runCatching { sslCertInstallManager.probeEnvironment(localCaStore.inspect()) }.getOrNull()
                val tracked = sslRestoreStateStore.load()
                val activeName = localCaStore.inspect()?.androidCertFileName
                val targets = (
                    tracked.installedSystemCerts +
                        (preEnv?.detectedKsuCertFiles ?: emptyList()) +
                        listOfNotNull(activeName)
                    ).distinct()
                val shouldUnmount = true
                val result = sslCertInstallManager.removeAndRestoreSystemStore(
                    certFileNames = targets,
                    unmountOverlay = shouldUnmount,
                )
                if (result.isSuccess) {
                    runCatching {
                        sslRestoreStateStore.clearSystemCerts(targets, unmountedOverlay = shouldUnmount)
                    }
                }
                refreshSslStatusBlocking()
                _sslMessage.value = result.fold(
                    onSuccess = { "$it. Restart apps for immediate effect." },
                    onFailure = { it.message ?: "Failed to remove CA from system store" },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun restoreDeviceSslAndProxy(deleteLocalCa: Boolean) {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Restoring device SSL stores & proxy..."
            val issues = ArrayList<String>()
            val restored = ArrayList<String>()
            try {
                // 1. Stop local proxy if running
                val snap = localHttpProxy.state.value
                if (snap.status == ProxyStatus.RUNNING) {
                    runCatching { localHttpProxy.stop() }
                    restored.add("proxy stopped")
                }

                // 2. Restore original global http_proxy (or clear if FridaScope applied / dangling loopback)
                val restoreState = sslRestoreStateStore.load()
                val currentGlobal = _activeGlobalHttpProxy.value
                    ?: runCatching { proxySettingsController.readGlobalProxy() }.getOrNull()
                val shouldRestoreProxy = restoreState.hasRecordedPreviousProxy ||
                    app.appliedGlobalProxyByApp ||
                    isDanglingLoopbackProxy(currentGlobal, proxyRunning = false)
                if (shouldRestoreProxy) {
                    val proxyRes = if (restoreState.hasRecordedPreviousProxy) {
                        proxySettingsController.restoreGlobalProxy(restoreState.previousGlobalHttpProxy)
                    } else {
                        proxySettingsController.clearGlobalProxy()
                    }
                    proxyRes.fold(
                        onSuccess = {
                            app.appliedGlobalProxyByApp = false
                            app.appliedGlobalProxyEndpoint = null
                            runCatching { sslRestoreStateStore.clearPreviousGlobalProxy() }
                            restored.add(
                                if (restoreState.previousGlobalHttpProxy != null) {
                                    "proxy restored (${restoreState.previousGlobalHttpProxy})"
                                } else {
                                    "proxy cleared"
                                },
                            )
                        },
                        onFailure = { err -> issues.add("proxy: ${err.message}") },
                    )
                }

                // 3. Probe device to pick up any certs in KernelSU module
                val activeCaInfo = runCatching { localCaStore.inspect() }.getOrNull()
                val preEnv = runCatching { sslCertInstallManager.probeEnvironment(activeCaInfo) }.getOrNull()
                val allSystemTargets = (
                    restoreState.installedSystemCerts +
                        (preEnv?.detectedKsuCertFiles ?: emptyList()) +
                        listOfNotNull(activeCaInfo?.androidCertFileName)
                    ).distinct()
                val allUserTargets = (
                    restoreState.installedUserCerts +
                        listOfNotNull(activeCaInfo?.androidCertFileName)
                    ).distinct()

                // 4. Remove system/APEX certs, remove KernelSU module, and unmount tmpfs overlays
                if (allSystemTargets.isNotEmpty() || preEnv?.isSystemOverlayActive == true || preEnv?.ksuModulePresent == true) {
                    val sysRes = sslCertInstallManager.removeAndRestoreSystemStore(
                        certFileNames = allSystemTargets,
                        unmountOverlay = true,
                    )
                    sysRes.fold(
                        onSuccess = {
                            runCatching { sslRestoreStateStore.clearSystemCerts(allSystemTargets, unmountedOverlay = true) }
                            restored.add("system/APEX store restored to stock")
                        },
                        onFailure = { err -> issues.add("system store: ${err.message}") },
                    )
                }

                // 5. Remove tracked user store certs
                if (allUserTargets.isNotEmpty()) {
                    val userRes = sslCertInstallManager.removeMultipleFromUserStoreRoot(allUserTargets)
                    userRes.fold(
                        onSuccess = {
                            runCatching { sslRestoreStateStore.clearUserCerts(allUserTargets) }
                            restored.add("user store cleaned")
                        },
                        onFailure = { err -> issues.add("user store: ${err.message}") },
                    )
                }

                // 6. Remove staged DER and temporary files
                val derRes = sslCertInstallManager.removeStagedArtifacts()
                derRes.fold(
                    onSuccess = {
                        runCatching { sslRestoreStateStore.setStagedDerByApp(false) }
                        restored.add("DER staging removed")
                    },
                    onFailure = { err -> issues.add("DER staging: ${err.message}") },
                )

                // 7. Optionally remove FridaScope's local CA keypair
                if (deleteLocalCa) {
                    val deleted = runCatching { localCaStore.remove() }.getOrDefault(false)
                    if (deleted) restored.add("local CA deleted")
                }

                refreshSslStatusBlocking()
                _sslMessage.value = if (issues.isEmpty()) {
                    "Device restored: ${restored.joinToString(", ")}. Restart apps for full effect."
                } else {
                    "Partial restore (${restored.joinToString(", ")}). Issues: ${issues.joinToString("; ")}"
                }
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    suspend fun resolveCaExportBytes(pem: Boolean): Pair<String, ByteArray>? =
        withContext(Dispatchers.IO) {
            val ca = runCatching { localCaStore.load() }.getOrNull() ?: return@withContext null
            val info = LocalCaGenerator.inspectCertificate(
                certificate = ca.certificate,
                certificateDer = ca.certificateDer,
                certificatePem = ca.certificatePem,
            )
            if (pem) {
                info.androidCertFileName to ca.certificatePem.toByteArray(Charsets.UTF_8)
            } else {
                "fridascope-ca.crt" to ca.certificateDer.copyOf()
            }
        }

    fun setProxyPort(port: Int): Boolean {
        if (!appPreferences.setProxyPort(port)) return false
        _proxyPort.value = port
        return true
    }

    fun setAutoGlobalProxy(enabled: Boolean) {
        appPreferences.setAutoGlobalProxy(enabled)
        _autoGlobalProxy.value = enabled
    }

    fun setKernelSuPersistCa(enabled: Boolean) {
        appPreferences.setKernelSuPersistCa(enabled)
        _kernelSuPersistCa.value = enabled
    }

    fun startLocalProxy() {
        if (_sslBusyAction.value != null) return
        val port = _proxyPort.value
        val autoApplyGlobal = _autoGlobalProxy.value
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Starting local proxy on 127.0.0.1:$port..."
            try {
                runCatching { localCaStore.createIfMissing() }.getOrElse { err ->
                    _sslMessage.value = "Failed to initialize local CA: ${err.message ?: err.javaClass.simpleName}"
                    return@launch
                }
                _caInfo.value = runCatching { localCaStore.inspect() }.getOrNull()

                // Start without caOverride so LocalHttpProxy always resolves the active CA from
                // localCaStore.load() (allowing live CA replacement + cache invalidation cleanly).
                val startResult = localHttpProxy.start(port = port)
                startResult.fold(
                    onSuccess = { boundPort ->
                        var suffix = ""
                        if (autoApplyGlobal) {
                            if (!app.appliedGlobalProxyByApp) {
                                val prev = runCatching { proxySettingsController.readGlobalProxy() }.getOrNull()
                                runCatching { sslRestoreStateStore.recordPreviousGlobalProxyIfUnset(prev) }
                            }
                            val globalRes = proxySettingsController.applyGlobalProxy(boundPort)
                            globalRes.fold(
                                onSuccess = { endpoint ->
                                    app.appliedGlobalProxyByApp = true
                                    app.appliedGlobalProxyEndpoint = endpoint
                                    suffix = " · global http_proxy set to $endpoint"
                                },
                                onFailure = { err ->
                                    app.appliedGlobalProxyByApp = false
                                    app.appliedGlobalProxyEndpoint = null
                                    suffix = " · global proxy failed: ${err.message ?: "root error"}"
                                },
                            )
                        }
                        refreshSslStatusBlocking()
                        _sslMessage.value = "Local proxy listening on 127.0.0.1:$boundPort$suffix"
                    },
                    onFailure = { err ->
                        refreshSslStatusBlocking()
                        _sslMessage.value = "Proxy failed to start: ${err.message ?: err.javaClass.simpleName}"
                    },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun stopLocalProxy() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Stopping local proxy..."
            try {
                val stoppedPort = localHttpProxy.state.value.port
                runCatching { localHttpProxy.stop() }
                val currentGlobal = _activeGlobalHttpProxy.value
                    ?: if (!app.appliedGlobalProxyByApp && stoppedPort != null) {
                        runCatching { proxySettingsController.readGlobalProxy() }.getOrNull()
                    } else {
                        null
                    }
                var suffix = ""
                if (shouldAutoClearGlobalProxyOnStop(
                        appliedByApp = app.appliedGlobalProxyByApp,
                        activeGlobalProxy = currentGlobal,
                        stoppedPort = stoppedPort,
                    )
                ) {
                    val savedPrev = sslRestoreStateStore.load()
                    val clearRes = if (savedPrev.hasRecordedPreviousProxy) {
                        proxySettingsController.restoreGlobalProxy(savedPrev.previousGlobalHttpProxy)
                    } else {
                        proxySettingsController.clearGlobalProxy()
                    }
                    app.appliedGlobalProxyByApp = false
                    app.appliedGlobalProxyEndpoint = null
                    if (clearRes.isSuccess) {
                        runCatching { sslRestoreStateStore.clearPreviousGlobalProxy() }
                    }
                    suffix = clearRes.fold(
                        onSuccess = { " · $it" },
                        onFailure = { " · failed to restore global proxy: ${it.message}" },
                    )
                }
                refreshSslStatusBlocking()
                _sslMessage.value = "Local proxy stopped$suffix"
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    fun clearGlobalHttpProxy() {
        if (_sslBusyAction.value != null) return
        viewModelScope.launch(Dispatchers.IO) {
            _sslBusyAction.value = "Clearing Android global HTTP proxy..."
            try {
                val res = proxySettingsController.clearGlobalProxy()
                app.appliedGlobalProxyByApp = false
                app.appliedGlobalProxyEndpoint = null
                if (res.isSuccess) {
                    runCatching { sslRestoreStateStore.clearPreviousGlobalProxy() }
                }
                refreshSslStatusBlocking()
                _sslMessage.value = res.fold(
                    onSuccess = { it },
                    onFailure = { it.message ?: "Failed to clear global HTTP proxy" },
                )
            } finally {
                _sslBusyAction.value = null
            }
        }
    }

    override fun onCleared() {
        // Intentionally do NOT stop an active trace here: the singleton TraceEngine is
        // application-scoped and kept alive across backgrounding/recreation by TraceForegroundService.
        super.onCleared()
    }

    private fun orderedProfiles(profiles: Set<HookProfile>): Set<HookProfile> =
        HookProfile.entries.filterTo(LinkedHashSet()) { it in profiles }
}
