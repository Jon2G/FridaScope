package com.fridascope.app.ui

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.TabRowDefaults
import androidx.compose.material3.TabRowDefaults.tabIndicatorOffset
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.fridascope.app.DEFAULT_MAX_RENDERED_ROWS
import com.fridascope.app.FridaScopeViewModel
import com.fridascope.app.filterAndCapEvents
import com.fridascope.app.formatByteCount
import com.fridascope.app.hasCallStack
import com.fridascope.app.isProxyCapturedEvent
import com.fridascope.app.resolveDisplayedAvoidRootDetection
import com.fridascope.app.resolveDisplayedCodeShareSlugs
import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.proxy.ProxyStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

private val REPORT_CATEGORIES = listOf(
    "network",
    "file",
    "crypto",
    "ipc",
    "location",
    "lifecycle",
    "codeshare",
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun LiveReportScreen(
    vm: FridaScopeViewModel,
    onOpenCodeShare: () -> Unit = {},
    onOpenEventDetail: (String?, TraceEvent) -> Unit = { _, _ -> },
    debugReportTabIndex: Int = 0,
    debugReportTabSignal: Int = 0,
) {
    val engineState by vm.engineState.collectAsStateWithLifecycle()
    val liveDisplay by vm.displayedLiveSnapshot.collectAsStateWithLifecycle()
    val selectedPackage by vm.selectedPackage.collectAsStateWithLifecycle()
    val selectedMode by vm.selectedMode.collectAsStateWithLifecycle()
    val selectedProfiles by vm.selectedProfiles.collectAsStateWithLifecycle()
    val avoidRootDetection by vm.avoidRootDetection.collectAsStateWithLifecycle()
    val reportFilter by vm.reportFilter.collectAsStateWithLifecycle()
    val savedSessions by vm.savedSessions.collectAsStateWithLifecycle()
    val sessionStorageStats by vm.sessionStorageStats.collectAsStateWithLifecycle()
    val viewingSaved by vm.viewingSavedSession.collectAsStateWithLifecycle()
    val codeShareLibrary by vm.codeShareLibrary.collectAsStateWithLifecycle()
    val proxyState by vm.proxyState.collectAsStateWithLifecycle()

    var showSessionsSheet by remember { mutableStateOf(false) }
    var selectedReportTab by remember { mutableIntStateOf(0) }
    LaunchedEffect(debugReportTabSignal) {
        if (debugReportTabSignal > 0) {
            selectedReportTab = debugReportTabIndex.coerceIn(0, 1)
        }
    }
    var detectionSearchQuery by remember { mutableStateOf("") }
    var selectedDetectionKind by remember { mutableStateOf<String?>(null) }
    var pendingExportSessionId by remember { mutableStateOf<String?>(null) }
    var pendingExportIncludeFullBodies by remember { mutableStateOf(false) }
    var exportChoiceDialogSessionId by remember { mutableStateOf<String?>(null) }
    var showExportChoiceDialog by remember { mutableStateOf(false) }

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val clipboardManager = LocalClipboardManager.current

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val sid = pendingExportSessionId
        val includeFull = pendingExportIncludeFullBodies
        pendingExportSessionId = null
        pendingExportIncludeFullBodies = false
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val payload = vm.resolveExportJson(sid, includeFullBodies = includeFull)
            if (payload == null) {
                snackbarHostState.showSnackbar("No canonical report available to export yet")
                return@launch
            }
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val bytes = payload.toByteArray(Charsets.UTF_8)
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    } ?: error("Unable to open output stream")
                    val name = resolveDisplayName(context, uri) ?: "report.json"
                    name to bytes.size
                }
            }
            result.fold(
                onSuccess = { (name, size) ->
                    val modeTag = if (includeFull) " (full bodies)" else ""
                    snackbarHostState.showSnackbar("Exported $name$modeTag ($size bytes)")
                },
                onFailure = { err ->
                    snackbarHostState.showSnackbar("Export failed: ${err.message ?: "I/O error"}")
                },
            )
        }
    }

    val beginExport: (String?) -> Unit = { targetSid ->
        scope.launch {
            val hasFull = vm.hasStoredBodies(targetSid)
            if (hasFull) {
                exportChoiceDialogSessionId = targetSid
                showExportChoiceDialog = true
            } else {
                pendingExportSessionId = targetSid
                pendingExportIncludeFullBodies = false
                exportLauncher.launch(vm.suggestedExportFileName(targetSid))
            }
        }
    }

    val isViewingSaved = viewingSaved != null
    val displayedEvents = viewingSaved?.events ?: liveDisplay.events
    val displayedSummary = viewingSaved?.summary ?: liveDisplay.summary
    val displayedDetections = viewingSaved?.detections ?: liveDisplay.detections
    val displayedDropped = viewingSaved?.droppedEvents ?: liveDisplay.droppedEvents
    val isActiveSession =
        engineState.status == TraceStatus.RUNNING || engineState.status == TraceStatus.CONNECTING
    val savedPkg = viewingSaved?.packageName
    val targetPkg = when {
        savedPkg != null -> savedPkg
        isActiveSession && engineState.packageName.isNotBlank() -> engineState.packageName
        else -> selectedPackage
    }

    val filteredResult = remember(displayedEvents, reportFilter) {
        filterAndCapEvents(
            events = displayedEvents,
            filter = reportFilter,
            maxRows = DEFAULT_MAX_RENDERED_ROWS,
        )
    }

    val statusBadgeText = when {
        isViewingSaved -> "SAVED"
        reportFilter.paused -> "PAUSED"
        else -> engineState.status.name
    }
    val statusBadgeColor = when {
        isViewingSaved -> FridaColors.Secondary
        reportFilter.paused -> FridaColors.Warning
        engineState.status == TraceStatus.RUNNING -> FridaColors.Primary
        engineState.status == TraceStatus.ERROR -> FridaColors.Danger
        engineState.status == TraceStatus.CONNECTING -> FridaColors.Warning
        else -> FridaColors.TextMuted
    }

    val isRunningOrConnecting = engineState.status == TraceStatus.RUNNING ||
        engineState.status == TraceStatus.CONNECTING
    val canExport = isViewingSaved || engineState.sessionId != null

    val activeProfileLabels = remember(viewingSaved, engineState.profiles, selectedProfiles) {
        val saved = viewingSaved
        if (saved != null && saved.profiles.isNotEmpty()) {
            saved.profiles.map { id ->
                HookProfile.fromId(id)?.displayName ?: id
            }
        } else {
            val active = engineState.profiles.ifEmpty { selectedProfiles }
            HookProfile.entries.filter { it in active }.map { it.displayName }
        }
    }
    val displayedAvoidRootDetection = resolveDisplayedAvoidRootDetection(
        viewingSaved = viewingSaved,
        engineState = engineState,
        preferenceValue = avoidRootDetection,
    )
    val displayedCodeShareSlugs = remember(viewingSaved, engineState, codeShareLibrary) {
        resolveDisplayedCodeShareSlugs(
            viewingSaved = viewingSaved,
            engineState = engineState,
            cachedLibrary = codeShareLibrary,
        )
    }

    Scaffold(
        containerColor = FridaColors.Background,
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            // Top Bar: Target Package & Status Pill + Saved Sessions button
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(6.dp))
                        .clickable(enabled = targetPkg.isNotBlank()) {
                            clipboardManager.setText(AnnotatedString(targetPkg))
                            scope.launch {
                                snackbarHostState.showSnackbar("Copied $targetPkg")
                            }
                        }
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                ) {
                    Text(
                        text = targetPkg.ifBlank { "(no package)" },
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Surface(
                            color = statusBadgeColor.copy(alpha = 0.16f),
                            shape = RoundedCornerShape(4.dp),
                            border = BorderStroke(1.dp, statusBadgeColor.copy(alpha = 0.65f)),
                        ) {
                            Text(
                                text = statusBadgeText,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = statusBadgeColor,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                            )
                        }
                        Text(
                            text = if (isViewingSaved) {
                                viewingSaved?.sessionId?.take(8).orEmpty()
                            } else {
                                buildString {
                                    append(selectedMode.name.lowercase(Locale.US))
                                    engineState.pid?.let { append(" · pid $it") }
                                }
                            },
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.TextMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                OutlinedButton(
                    onClick = {
                        vm.refreshSavedSessions()
                        showSessionsSheet = true
                    },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Text("Sessions (${savedSessions.size})", style = MaterialTheme.typography.labelMedium)
                }
            }

            // Active profile badges + transparent Avoid root, Local Proxy & CodeShare indicators
            val isLocalProxyRunning = proxyState.status == ProxyStatus.RUNNING && proxyState.port != null
            if (activeProfileLabels.isNotEmpty() || displayedAvoidRootDetection || displayedCodeShareSlugs.isNotEmpty() || isLocalProxyRunning) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    if (isLocalProxyRunning) {
                        Surface(
                            color = FridaColors.SuccessSurface,
                            shape = RoundedCornerShape(5.dp),
                            border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.7f)),
                        ) {
                            Text(
                                text = "Proxy :${proxyState.port}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = FridaColors.Primary,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                            )
                        }
                    }
                    if (displayedAvoidRootDetection) {
                        Surface(
                            color = FridaColors.SuccessSurface,
                            shape = RoundedCornerShape(5.dp),
                            border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.6f)),
                        ) {
                            Text(
                                text = "Avoid root: ON",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = FridaColors.Primary,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                            )
                        }
                    }
                    if (displayedCodeShareSlugs.isNotEmpty()) {
                        Surface(
                            color = Color(0xFF102424),
                            shape = RoundedCornerShape(5.dp),
                            border = BorderStroke(1.dp, Color(0xFF80CBC4).copy(alpha = 0.7f)),
                            modifier = Modifier.clickable(onClick = onOpenCodeShare),
                        ) {
                            Text(
                                text = "CodeShare: ${displayedCodeShareSlugs.size}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.SemiBold,
                                color = Color(0xFF80CBC4),
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                            )
                        }
                    }
                    activeProfileLabels.forEach { label ->
                        Surface(
                            color = FridaColors.SurfaceElevated,
                            shape = RoundedCornerShape(5.dp),
                        ) {
                            Text(
                                text = label,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = FridaColors.Secondary,
                                modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
            }

            // Primary Controls Row: Start/Stop, Pause/Resume, Clear, Export JSON
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                if (isViewingSaved) {
                    Button(
                        onClick = { vm.exitSavedSession() },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        modifier = Modifier.weight(1.2f),
                    ) {
                        Text("Back to Live", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                } else if (isRunningOrConnecting) {
                    Button(
                        onClick = { vm.stopTrace() },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = Color(0xFFD32F2F),
                            contentColor = Color.White,
                        ),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Stop", maxLines = 1)
                    }
                } else {
                    Button(
                        onClick = { vm.startTrace() },
                        enabled = selectedPackage.isNotBlank(),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Start", maxLines = 1)
                    }
                }

                if (!isViewingSaved) {
                    val canTogglePause = engineState.status == TraceStatus.RUNNING || reportFilter.paused
                    OutlinedButton(
                        onClick = { vm.togglePause() },
                        enabled = canTogglePause,
                        border = BorderStroke(
                            1.dp,
                            if (reportFilter.paused) FridaColors.Warning else FridaColors.SurfaceBorder,
                        ),
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text(
                            text = if (reportFilter.paused) "Resume" else "Pause",
                            color = if (reportFilter.paused) FridaColors.Warning else FridaColors.TextPrimary,
                            maxLines = 1,
                        )
                    }
                }

                OutlinedButton(
                    onClick = { vm.clearVisibleEvents() },
                    enabled = displayedEvents.isNotEmpty(),
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                    modifier = Modifier.weight(0.85f),
                ) {
                    Text("Clear", maxLines = 1)
                }

                OutlinedButton(
                    onClick = { beginExport(viewingSaved?.sessionId) },
                    enabled = canExport,
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 8.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Export", maxLines = 1)
                }
            }

            // Paused freeze notice + buffered new event count
            if (!isViewingSaved && reportFilter.paused) {
                Surface(
                    color = FridaColors.PausedSurface,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, FridaColors.Warning.copy(alpha = 0.65f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 7.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "UI Frozen · Engine still capturing",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.Warning,
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (liveDisplay.bufferedNewEvents > 0) {
                            Surface(
                                color = FridaColors.Warning.copy(alpha = 0.22f),
                                shape = RoundedCornerShape(4.dp),
                            ) {
                                Text(
                                    text = "+${liveDisplay.bufferedNewEvents} new",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = FridaColors.Warning,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                )
                            }
                        }
                    }
                }
            }

            // Error notice
            if (!isViewingSaved) {
                engineState.lastError?.let { err ->
                    Surface(
                        color = FridaColors.DangerSurface,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, FridaColors.DangerBorder),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "Error: $err",
                            color = Color(0xFFFF8A80),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }
            }

            // Saved session path banner when stopped
            val savedPath = engineState.persistedSessionPath
            if (!isViewingSaved && engineState.status == TraceStatus.STOPPED && !savedPath.isNullOrBlank()) {
                val savedFileName = File(savedPath).name
                Surface(
                    color = FridaColors.SuccessSurface,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 7.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Saved: $savedFileName",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.Primary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            // Script error callout banner: clearly displays full failing script name(s) without truncation
            val scriptErrors = remember(displayedDetections) {
                displayedDetections.filter { it.kind == "script-error" }
            }
            if (scriptErrors.isNotEmpty()) {
                val failedScripts = remember(scriptErrors) {
                    scriptErrors.map { it.signal }.distinct()
                }
                val firstErrorLine = remember(scriptErrors) {
                    scriptErrors.last().detail.lineSequence().firstOrNull()?.trim().orEmpty()
                }
                Surface(
                    color = FridaColors.DangerSurface,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, FridaColors.DangerBorder),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            selectedDetectionKind = "script-error"
                            selectedReportTab = 1
                        },
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Warning,
                                    contentDescription = "Script error",
                                    tint = FridaColors.Danger,
                                    modifier = Modifier.size(16.dp),
                                )
                                Text(
                                    text = if (failedScripts.size == 1) {
                                        "FRIDA SCRIPT FAILED"
                                    } else {
                                        "FRIDA SCRIPTS FAILED (${failedScripts.size})"
                                    },
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = Color(0xFFFF8A80),
                                )
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    text = "Inspect",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = Color(0xFFFF8A80),
                                )
                                Icon(
                                    imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                                    contentDescription = "Open script errors",
                                    tint = Color(0xFFFF8A80),
                                    modifier = Modifier.size(16.dp),
                                )
                            }
                        }
                        failedScripts.forEach { scriptLabel ->
                            Text(
                                text = scriptLabel,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Bold,
                                color = FridaColors.TextPrimary,
                            )
                        }
                        if (firstErrorLine.isNotEmpty()) {
                            Text(
                                text = firstErrorLine,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = FridaColors.TextMuted,
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                }
            }

            // Dedicated Tabs: Events vs Detections / Detach Signals
            val detectionsAccent = if (displayedDetections.isNotEmpty()) FridaColors.Danger else FridaColors.TextMuted
            val activeTabColor = if (selectedReportTab == 0) FridaColors.Primary else detectionsAccent
            TabRow(
                selectedTabIndex = selectedReportTab,
                containerColor = FridaColors.Surface,
                contentColor = activeTabColor,
                indicator = { tabPositions ->
                    if (selectedReportTab < tabPositions.size) {
                        TabRowDefaults.SecondaryIndicator(
                            modifier = Modifier.tabIndicatorOffset(tabPositions[selectedReportTab]),
                            color = activeTabColor,
                        )
                    }
                },
                modifier = Modifier.clip(RoundedCornerShape(8.dp)),
            ) {
                Tab(
                    selected = selectedReportTab == 0,
                    onClick = { selectedReportTab = 0 },
                    text = {
                        Text(
                            text = "Events (${displayedEvents.size})",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (selectedReportTab == 0) FontWeight.Bold else FontWeight.Normal,
                            color = if (selectedReportTab == 0) FridaColors.Primary else FridaColors.TextMuted,
                            maxLines = 1,
                        )
                    },
                )
                Tab(
                    selected = selectedReportTab == 1,
                    onClick = { selectedReportTab = 1 },
                    text = {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(5.dp),
                        ) {
                            if (displayedDetections.isNotEmpty()) {
                                Icon(
                                    imageVector = Icons.Default.Warning,
                                    contentDescription = null,
                                    tint = FridaColors.Danger,
                                    modifier = Modifier.size(14.dp),
                                )
                            }
                            Text(
                                text = "Detections (${displayedDetections.size})",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (selectedReportTab == 1) FontWeight.Bold else FontWeight.Normal,
                                color = if (selectedReportTab == 1) detectionsAccent else {
                                    if (displayedDetections.isNotEmpty()) Color(0xFFFF8A80) else FridaColors.TextMuted
                                },
                                maxLines = 1,
                            )
                        }
                    },
                )
            }

            if (selectedReportTab == 0) {
                // Category filter chips (All + 6 categories)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    FilterChip(
                        selected = reportFilter.selectedCategories.isEmpty(),
                        onClick = { vm.clearCategoryFilters() },
                        label = { Text("All") },
                    )
                    REPORT_CATEGORIES.forEach { category ->
                        val count = displayedSummary.byCategory[category]
                        val label = if (count != null && count > 0) "$category ($count)" else category
                        FilterChip(
                            selected = category in reportFilter.selectedCategories,
                            onClick = { vm.toggleCategoryFilter(category) },
                            label = { Text(label) },
                        )
                    }
                }

                // Free-text filter input
                OutlinedTextField(
                    value = reportFilter.searchQuery,
                    onValueChange = { vm.updateReportSearchQuery(it) },
                    placeholder = { Text("Filter by API, category, or args...") },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Default.Search,
                            contentDescription = null,
                            tint = FridaColors.TextMuted,
                        )
                    },
                    trailingIcon = {
                        if (reportFilter.searchQuery.isNotEmpty()) {
                            IconButton(onClick = { vm.updateReportSearchQuery("") }) {
                                Icon(
                                    imageVector = Icons.Default.Close,
                                    contentDescription = "Clear filter text",
                                    tint = FridaColors.TextMuted,
                                )
                            }
                        }
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                // Metrics strip
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Events: ${filteredResult.visibleRows.size}/${filteredResult.totalMatchingCount} shown (${displayedEvents.size} total)",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.Secondary,
                    )
                    Text(
                        text = "dropped=$displayedDropped",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (displayedDropped > 0) FridaColors.Warning else FridaColors.TextMuted,
                    )
                }

                // Virtualized event stream (hard capped at 1,000 aggregated rows)
                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentPadding = PaddingValues(bottom = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (filteredResult.visibleRows.isEmpty()) {
                        item(key = "empty_events") {
                            Surface(
                                color = FridaColors.Surface,
                                shape = RoundedCornerShape(10.dp),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = when {
                                        displayedEvents.isEmpty() && isRunningOrConnecting ->
                                            "Listening for hooked API calls on $targetPkg..."
                                        displayedEvents.isEmpty() ->
                                            "Tap Start to begin tracing $targetPkg."
                                        else ->
                                            "No events match the active category/text filters (or view was cleared)."
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = FridaColors.TextMuted,
                                    modifier = Modifier.padding(16.dp),
                                )
                            }
                        }
                    } else {
                        val activeSessionId = viewingSaved?.sessionId ?: engineState.sessionId
                        itemsIndexed(
                            items = filteredResult.visibleRows,
                            key = { idx, ev -> "$idx:${ev.category}:${ev.api}:${ev.t}" },
                        ) { _, ev ->
                            AggregatedEventCard(
                                event = ev,
                                onClick = { onOpenEventDetail(activeSessionId, ev) },
                            )
                        }
                    }

                    if (filteredResult.overflowCount > 0) {
                        item(key = "overflow_indicator") {
                            Surface(
                                color = FridaColors.PausedSurface,
                                shape = RoundedCornerShape(8.dp),
                                border = BorderStroke(1.dp, FridaColors.Warning.copy(alpha = 0.55f)),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "+${filteredResult.overflowCount} additional matching rows capped at $DEFAULT_MAX_RENDERED_ROWS — narrow filters or tap Export for complete canonical JSON",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FridaColors.Warning,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                    }
                }
            } else {
                DetectionsTabContent(
                    detections = displayedDetections,
                    searchQuery = detectionSearchQuery,
                    selectedKind = selectedDetectionKind,
                    onSearchQueryChange = { detectionSearchQuery = it },
                    onSelectKind = { selectedDetectionKind = it },
                    onCopyDetection = { line ->
                        clipboardManager.setText(AnnotatedString(line))
                        scope.launch {
                            snackbarHostState.showSnackbar("Copied detection signal")
                        }
                    },
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                )
            }
        }
    }

    if (showSessionsSheet) {
        SavedSessionsSheet(
            sessions = savedSessions,
            storageStats = sessionStorageStats,
            activeViewedSessionId = viewingSaved?.sessionId,
            onDismiss = { showSessionsSheet = false },
            onRefresh = { vm.refreshSavedSessions() },
            onOpenSession = { sessionId ->
                showSessionsSheet = false
                vm.openSavedSession(sessionId)
            },
            onExportSession = { sessionId ->
                showSessionsSheet = false
                beginExport(sessionId)
            },
            onDeleteSession = { sessionId ->
                vm.deleteSavedSession(sessionId)
            },
            onClearAllSessions = {
                vm.clearSavedSessions()
            },
            onReturnToLive = {
                showSessionsSheet = false
                vm.exitSavedSession()
            },
        )
    }

    if (showExportChoiceDialog) {
        AlertDialog(
            onDismissRequest = { showExportChoiceDialog = false },
            containerColor = FridaColors.Surface,
            title = {
                Text(
                    text = "Export JSON Report",
                    color = FridaColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Text(
                    text = "This session has full network bodies (> 4 KB) saved in the local app database. Would you like to include full bodies in the exported JSON?",
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        val sid = exportChoiceDialogSessionId
                        showExportChoiceDialog = false
                        pendingExportSessionId = sid
                        pendingExportIncludeFullBodies = true
                        exportLauncher.launch(vm.suggestedExportFileName(sid))
                    },
                ) {
                    Text("Full Bodies")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        val sid = exportChoiceDialogSessionId
                        showExportChoiceDialog = false
                        pendingExportSessionId = sid
                        pendingExportIncludeFullBodies = false
                        exportLauncher.launch(vm.suggestedExportFileName(sid))
                    },
                ) {
                    Text("4 KB Previews")
                }
            },
        )
    }
}

@Composable
private fun DetectionsTabContent(
    detections: List<DetectionRecord>,
    searchQuery: String,
    selectedKind: String?,
    onSearchQueryChange: (String) -> Unit,
    onSelectKind: (String?) -> Unit,
    onCopyDetection: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val kindCounts = remember(detections) {
        val counts = LinkedHashMap<String, Int>()
        for (d in detections) {
            counts[d.kind] = (counts[d.kind] ?: 0) + 1
        }
        counts
    }
    val filtered = remember(detections, searchQuery, selectedKind) {
        val q = searchQuery.trim().lowercase(Locale.US)
        detections.filter { d ->
            val kindOk = selectedKind == null || d.kind == selectedKind
            val textOk = q.isEmpty() ||
                d.kind.lowercase(Locale.US).contains(q) ||
                d.signal.lowercase(Locale.US).contains(q) ||
                d.detail.lowercase(Locale.US).contains(q)
            kindOk && textOk
        }
    }

    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        if (kindCounts.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                FilterChip(
                    selected = selectedKind == null,
                    onClick = { onSelectKind(null) },
                    label = { Text("All (${detections.size})") },
                )
                kindCounts.forEach { (kind, count) ->
                    FilterChip(
                        selected = selectedKind == kind,
                        onClick = { onSelectKind(if (selectedKind == kind) null else kind) },
                        label = { Text("$kind ($count)") },
                    )
                }
            }
        }

        OutlinedTextField(
            value = searchQuery,
            onValueChange = onSearchQueryChange,
            placeholder = { Text("Filter detections by kind, signal, or detail...") },
            leadingIcon = {
                Icon(
                    imageVector = Icons.Default.Search,
                    contentDescription = null,
                    tint = FridaColors.TextMuted,
                )
            },
            trailingIcon = {
                if (searchQuery.isNotEmpty()) {
                    IconButton(onClick = { onSearchQueryChange("") }) {
                        Icon(
                            imageVector = Icons.Default.Close,
                            contentDescription = "Clear detection filter",
                            tint = FridaColors.TextMuted,
                        )
                    }
                }
            },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Text(
            text = "Detections / Detach Signals: ${filtered.size}/${detections.size} shown (tap any row to copy)",
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.labelSmall,
            color = if (detections.isNotEmpty()) Color(0xFFFF8A80) else FridaColors.TextMuted,
        )

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            contentPadding = PaddingValues(bottom = 12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (filtered.isEmpty()) {
                item(key = "empty_detections") {
                    Surface(
                        color = FridaColors.Surface,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = if (detections.isEmpty()) {
                                "No root probes, Frida probes, or unexpected detach signals recorded."
                            } else {
                                "No detections match the active filter."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextMuted,
                            modifier = Modifier.padding(16.dp),
                        )
                    }
                }
            } else {
                itemsIndexed(
                    items = filtered,
                    key = { idx, d -> "$idx:${d.t}:${d.kind}:${d.signal}" },
                ) { _, d ->
                    val detailSuffix = if (d.detail.isNotBlank()) " ${d.detail}" else ""
                    val copyLine = "[${d.t}s] ${d.kind}: ${d.signal}$detailSuffix"
                    Card(
                        colors = CardDefaults.cardColors(containerColor = FridaColors.DangerSurface),
                        border = BorderStroke(1.dp, FridaColors.DangerBorder),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onCopyDetection(copyLine) },
                    ) {
                        Column(
                            modifier = Modifier.padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = String.format(Locale.US, "%.3fs", d.t),
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FridaColors.TextMuted,
                                )
                                Surface(
                                    color = FridaColors.Danger.copy(alpha = 0.22f),
                                    shape = RoundedCornerShape(4.dp),
                                ) {
                                    Text(
                                        text = d.kind,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.Bold,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = Color(0xFFFF8A80),
                                        modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                                    )
                                }
                                if (d.kind != "script-error") {
                                    Text(
                                        text = d.signal,
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = FridaColors.TextPrimary,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            if (d.kind == "script-error") {
                                Text(
                                    text = "Script: ${d.signal}",
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = Color(0xFFFF8A80),
                                )
                            }
                            if (d.detail.isNotBlank()) {
                                Text(
                                    text = d.detail,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = FridaColors.TextPrimary,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .background(FridaColors.Background, RoundedCornerShape(6.dp))
                                        .padding(horizontal = 8.dp, vertical = 5.dp),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AggregatedEventCard(
    event: TraceEvent,
    onClick: () -> Unit,
) {
    val catColor = categoryAccentColor(event.category)
    val isCodeShareError = event.category == "codeshare" && event.api == "CodeShare.error"
    val isNetworkHttp = event.category == "network" &&
        (!event.args["url"].isNullOrBlank() || !event.args["method"].isNullOrBlank())
    val formattedArgs = remember(event.args, isNetworkHttp, isCodeShareError) {
        if (event.args.isEmpty()) {
            ""
        } else if (isCodeShareError) {
            event.args["error"] ?: event.args["detail"] ?: event.args.entries.joinToString(" | ") { (k, v) -> "$k=$v" }
        } else if (isNetworkHttp) {
            event.args["url"].orEmpty().ifBlank {
                event.args.entries.joinToString(" | ") { (k, v) -> "$k=$v" }
            }
        } else {
            event.args.entries.joinToString(" | ") { (k, v) -> "$k=$v" }
        }
    }

    Card(
        colors = CardDefaults.cardColors(
            containerColor = if (isCodeShareError) FridaColors.DangerSurface else FridaColors.Surface,
        ),
        border = BorderStroke(
            1.dp,
            if (isCodeShareError) FridaColors.DangerBorder else FridaColors.SurfaceBorder,
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
    ) {
        Column(modifier = Modifier.padding(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = String.format(Locale.US, "%.2fs", event.t),
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.TextMuted,
                    )
                    Surface(
                        color = catColor.copy(alpha = 0.16f),
                        shape = RoundedCornerShape(4.dp),
                    ) {
                        Text(
                            text = event.category,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = catColor,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                        )
                    }
                    Text(
                        text = event.api,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Surface(
                        color = FridaColors.SurfaceElevated,
                        shape = RoundedCornerShape(5.dp),
                    ) {
                        Text(
                            text = "x${event.count}",
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.Secondary,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                        )
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = "Inspect event details",
                        tint = FridaColors.TextMuted,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }

            if (isCodeShareError) {
                val failedScript = event.args["script"].orEmpty()
                val failedLine = event.args["line"].orEmpty()
                if (failedScript.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(5.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Surface(
                            color = FridaColors.Danger.copy(alpha = 0.22f),
                            shape = RoundedCornerShape(4.dp),
                        ) {
                            Text(
                                text = if (failedLine.isNotEmpty()) "FAILED · line $failedLine" else "FAILED",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                                color = Color(0xFFFF8A80),
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                            )
                        }
                        Text(
                            text = failedScript,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.Bold,
                            color = FridaColors.TextPrimary,
                        )
                    }
                }
            }

            if (isNetworkHttp) {
                val isProxyEvent = isProxyCapturedEvent(event)
                val eventHasStack = hasCallStack(event)
                val method = event.args["method"].orEmpty()
                val status = event.args["status"].orEmpty()
                val statusMessage = event.args["status_message"].orEmpty()
                val netError = event.args["error"].orEmpty()
                val reqSize = formatByteCount(event.args["request_body_bytes"])
                val resSize = formatByteCount(event.args["response_body_bytes"])
                if (isProxyEvent || eventHasStack || method.isNotEmpty() || status.isNotEmpty() ||
                    netError.isNotEmpty() || reqSize != null || resSize != null
                ) {
                    Spacer(modifier = Modifier.height(5.dp))
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        if (isProxyEvent) {
                            Surface(
                                color = FridaColors.Primary.copy(alpha = 0.16f),
                                shape = RoundedCornerShape(4.dp),
                                border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.5f)),
                            ) {
                                Text(
                                    text = "PROXY",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = FridaColors.Primary,
                                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                )
                            }
                        }
                        if (eventHasStack) {
                            val stackAccent = Color(0xFFCE93D8)
                            Surface(
                                color = stackAccent.copy(alpha = 0.16f),
                                shape = RoundedCornerShape(4.dp),
                                border = BorderStroke(1.dp, stackAccent.copy(alpha = 0.5f)),
                            ) {
                                Text(
                                    text = "STACK",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = stackAccent,
                                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                )
                            }
                        }
                        if (method.isNotEmpty()) {
                            Surface(
                                color = FridaColors.Secondary.copy(alpha = 0.14f),
                                shape = RoundedCornerShape(4.dp),
                            ) {
                                Text(
                                    text = method,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = FridaColors.Secondary,
                                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                )
                            }
                        }
                        if (status.isNotEmpty()) {
                            val stColor = httpStatusColor(status)
                            val statusLabel = if (statusMessage.isNotEmpty() && statusMessage.length <= 20) {
                                "HTTP $status $statusMessage"
                            } else {
                                "HTTP $status"
                            }
                            Surface(
                                color = stColor.copy(alpha = 0.16f),
                                shape = RoundedCornerShape(4.dp),
                                border = BorderStroke(1.dp, stColor.copy(alpha = 0.45f)),
                            ) {
                                Text(
                                    text = statusLabel,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = stColor,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                                )
                            }
                        } else if (netError.isNotEmpty()) {
                            Surface(
                                color = FridaColors.Danger.copy(alpha = 0.16f),
                                shape = RoundedCornerShape(4.dp),
                                border = BorderStroke(1.dp, FridaColors.Danger.copy(alpha = 0.45f)),
                            ) {
                                Text(
                                    text = "HTTP ERR",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = FridaColors.Danger,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                                )
                            }
                        }
                        if (reqSize != null) {
                            Surface(
                                color = FridaColors.SurfaceElevated,
                                shape = RoundedCornerShape(4.dp),
                            ) {
                                Text(
                                    text = "Req $reqSize",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FridaColors.TextMuted,
                                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                )
                            }
                        }
                        if (resSize != null) {
                            Surface(
                                color = FridaColors.SurfaceElevated,
                                shape = RoundedCornerShape(4.dp),
                            ) {
                                Text(
                                    text = "Res $resSize",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FridaColors.TextMuted,
                                    modifier = Modifier.padding(horizontal = 5.dp, vertical = 1.dp),
                                )
                            }
                        }
                    }
                }
            }

            if (formattedArgs.isNotEmpty()) {
                Spacer(modifier = Modifier.height(5.dp))
                Text(
                    text = formattedArgs,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextPrimary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier
                        .background(FridaColors.Background, RoundedCornerShape(6.dp))
                        .padding(horizontal = 8.dp, vertical = 5.dp)
                        .fillMaxWidth(),
                )
            }
        }
    }
}

private fun resolveDisplayName(context: Context, uri: Uri): String? {
    return runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) cursor.getString(idx) else null
            } else {
                null
            }
        }
    }.getOrNull() ?: uri.lastPathSegment
}
