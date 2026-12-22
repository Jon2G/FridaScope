package com.fridascope.app.ui

import android.graphics.Bitmap
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.pulltorefresh.PullToRefreshBox
import androidx.compose.material3.pulltorefresh.PullToRefreshDefaults
import androidx.compose.material3.pulltorefresh.rememberPullToRefreshState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.fridascope.app.AppFilterMode
import com.fridascope.app.AppSelectorItem
import com.fridascope.app.FridaScopeViewModel
import com.fridascope.app.filterInstalledApps
import com.fridascope.app.root.ServerDiagnostics
import com.fridascope.app.root.ServerHealthKind
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
fun AppSelectorScreen(
    vm: FridaScopeViewModel,
    onOpenLiveReport: () -> Unit,
    onOpenCodeShare: () -> Unit = {},
) {
    val installedApps by vm.installedApps.collectAsStateWithLifecycle()
    val isLoadingApps by vm.isLoadingApps.collectAsStateWithLifecycle()
    val isRefreshingApps by vm.isRefreshingApps.collectAsStateWithLifecycle()
    val recents by vm.recentPackages.collectAsStateWithLifecycle()
    val runningPids by vm.runningPids.collectAsStateWithLifecycle()
    val searchQuery by vm.appSearchQuery.collectAsStateWithLifecycle()
    val filterMode by vm.appFilterMode.collectAsStateWithLifecycle()
    val selectedMode by vm.selectedMode.collectAsStateWithLifecycle()
    val selectedProfiles by vm.selectedProfiles.collectAsStateWithLifecycle()
    val selectedPackage by vm.selectedPackage.collectAsStateWithLifecycle()
    val avoidRootDetection by vm.avoidRootDetection.collectAsStateWithLifecycle()
    val serverDiagnostics by vm.serverDiagnostics.collectAsStateWithLifecycle()
    val serverActionInProgress by vm.serverActionInProgress.collectAsStateWithLifecycle()
    val serverStatus by vm.serverStatus.collectAsStateWithLifecycle()
    val savedSessions by vm.savedSessions.collectAsStateWithLifecycle()
    val sessionStorageStats by vm.sessionStorageStats.collectAsStateWithLifecycle()
    val codeShareLibrary by vm.codeShareLibrary.collectAsStateWithLifecycle()
    val enabledCodeShare = remember(codeShareLibrary) { codeShareLibrary.filter { it.enabled } }

    var configExpanded by remember { mutableStateOf(false) }
    var showManualDialog by remember { mutableStateOf(false) }
    var manualPackageDraft by remember { mutableStateOf(selectedPackage) }
    var showSessionsSheet by remember { mutableStateOf(false) }
    var pendingExportSessionId by remember { mutableStateOf<String?>(null) }

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val sid = pendingExportSessionId
        pendingExportSessionId = null
        if (uri == null || sid == null) return@rememberLauncherForActivityResult
        scope.launch {
            val payload = vm.resolveExportJson(sid)
            if (payload == null) {
                snackbarHostState.showSnackbar("Session report unavailable for export")
                return@launch
            }
            val writtenBytes = withContext(Dispatchers.IO) {
                runCatching {
                    val bytes = payload.toByteArray(Charsets.UTF_8)
                    context.contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(bytes)
                        out.flush()
                    } ?: error("Unable to open destination URI")
                    bytes.size
                }
            }
            writtenBytes.fold(
                onSuccess = { size ->
                    snackbarHostState.showSnackbar("Exported canonical JSON ($size bytes)")
                },
                onFailure = { err ->
                    snackbarHostState.showSnackbar("Export failed: ${err.message ?: "I/O error"}")
                },
            )
        }
    }

    val filtered = remember(installedApps, recents, runningPids, searchQuery, filterMode) {
        filterInstalledApps(
            apps = installedApps,
            recents = recents,
            runningPids = runningPids,
            query = searchQuery,
            filterMode = filterMode,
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
            // Top bar: brand + quick Manual Package + Saved Sessions
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "FridaScope",
                        style = MaterialTheme.typography.headlineSmall,
                        color = FridaColors.Primary,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "Select target app to trace",
                        style = MaterialTheme.typography.labelMedium,
                        color = FridaColors.TextMuted,
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedButton(
                        onClick = {
                            manualPackageDraft = selectedPackage
                            showManualDialog = true
                        },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Text("Manual", style = MaterialTheme.typography.labelMedium)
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
            }

            // Rooted loopback frida-server diagnostics + explicit Start/Stop controls
            FridaServerDiagnosticsCard(
                diagnostics = serverDiagnostics,
                fallbackStatus = serverStatus,
                actionInProgress = serverActionInProgress,
                activePidCount = runningPids.size,
                onRefresh = { vm.checkServerHealth() },
                onStart = { vm.startFridaServer() },
                onStop = { vm.stopFridaServer() },
            )

            // Collapsible Attach Mode + 6-category Hook Profiles bar
            Surface(
                color = FridaColors.Surface,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.fillMaxWidth()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { configExpanded = !configExpanded }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Text(
                                text = "Mode: ${selectedMode.name.lowercase()}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelMedium,
                                color = FridaColors.Primary,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "·",
                                color = FridaColors.TextMuted,
                            )
                            Text(
                                text = "Hooks: ${selectedProfiles.size}/${HookProfile.entries.size}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelMedium,
                                color = FridaColors.Secondary,
                            )
                            Text(
                                text = "·",
                                color = FridaColors.TextMuted,
                            )
                            Text(
                                text = if (avoidRootDetection) "Avoid root: ON" else "Avoid root: OFF",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelMedium,
                                color = if (avoidRootDetection) FridaColors.Primary else FridaColors.TextMuted,
                                fontWeight = if (avoidRootDetection) FontWeight.SemiBold else FontWeight.Normal,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Icon(
                            imageVector = if (configExpanded) {
                                Icons.Default.KeyboardArrowUp
                            } else {
                                Icons.Default.KeyboardArrowDown
                            },
                            contentDescription = if (configExpanded) "Collapse trace config" else "Expand trace config",
                            tint = FridaColors.TextMuted,
                        )
                    }

                    if (configExpanded) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(start = 12.dp, end = 12.dp, bottom = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = selectedMode == AttachMode.SPAWN,
                                    onClick = { vm.selectAttachMode(AttachMode.SPAWN) },
                                    label = { Text("Spawn") },
                                )
                                FilterChip(
                                    selected = selectedMode == AttachMode.ATTACH,
                                    onClick = { vm.selectAttachMode(AttachMode.ATTACH) },
                                    label = { Text("Attach") },
                                )
                            }
                            FlowRow(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                HookProfile.entries.forEach { profile ->
                                    FilterChip(
                                        selected = profile in selectedProfiles,
                                        onClick = { vm.toggleProfile(profile) },
                                        label = { Text(profile.displayName) },
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Compact active CodeShare banner (only shown when scripts are enabled; full catalog is in the CodeShare bottom tab)
            if (enabledCodeShare.isNotEmpty()) {
                Surface(
                    color = FridaColors.Surface,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.55f)),
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenCodeShare),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(
                                imageVector = Icons.Default.Star,
                                contentDescription = "Active CodeShare scripts",
                                tint = FridaColors.Primary,
                                modifier = Modifier.size(16.dp),
                            )
                            Text(
                                text = "CodeShare (${enabledCodeShare.size}): ${enabledCodeShare.joinToString(", ") { it.slug }}",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = FridaColors.Primary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                            contentDescription = "Manage CodeShare scripts",
                            tint = FridaColors.TextMuted,
                        )
                    }
                }
            }

            // Real-time search bar
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { vm.updateAppSearchQuery(it) },
                placeholder = { Text("Search app name or package...") },
                leadingIcon = {
                    Icon(
                        imageVector = Icons.Default.Search,
                        contentDescription = null,
                        tint = FridaColors.TextMuted,
                    )
                },
                trailingIcon = {
                    if (searchQuery.isNotEmpty()) {
                        IconButton(onClick = { vm.updateAppSearchQuery("") }) {
                            Icon(
                                imageVector = Icons.Default.Close,
                                contentDescription = "Clear search",
                                tint = FridaColors.TextMuted,
                            )
                        }
                    }
                },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            // User / System / All filter chips + count
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppFilterMode.entries.forEach { mode ->
                        FilterChip(
                            selected = filterMode == mode,
                            onClick = { vm.selectAppFilterMode(mode) },
                            label = { Text(mode.displayName) },
                        )
                    }
                }
                Text(
                    text = "${filtered.totalCount} apps",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    color = FridaColors.TextMuted,
                )
            }

            // Virtualized app list (Recents first, then alphabetical) with pull-to-refresh
            if (isLoadingApps && installedApps.isEmpty()) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        CircularProgressIndicator(color = FridaColors.Primary)
                        Text(
                            text = "Enumerating installed apps...",
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextMuted,
                        )
                    }
                }
            } else {
                val pullRefreshState = rememberPullToRefreshState()
                PullToRefreshBox(
                    isRefreshing = isRefreshingApps,
                    onRefresh = { vm.pullRefreshApps() },
                    state = pullRefreshState,
                    indicator = {
                        PullToRefreshDefaults.Indicator(
                            state = pullRefreshState,
                            isRefreshing = isRefreshingApps,
                            containerColor = FridaColors.SurfaceElevated,
                            color = FridaColors.Primary,
                            modifier = Modifier.align(Alignment.TopCenter),
                        )
                    },
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                ) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(bottom = 12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        if (filtered.totalCount == 0) {
                            item(key = "empty_state") {
                                Box(
                                    modifier = Modifier.fillParentMaxSize(),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    Text(
                                        text = "No matching apps for \"$searchQuery\" (${filterMode.displayName})",
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = FridaColors.TextMuted,
                                    )
                                }
                            }
                        } else {
                            if (filtered.recents.isNotEmpty()) {
                                item(key = "section_recents") {
                                    SectionHeader(text = "RECENTS (${filtered.recents.size})")
                                }
                                items(
                                    items = filtered.recents,
                                    key = { "recent:${it.app.packageName}" },
                                ) { item ->
                                    AppSelectorRow(
                                        item = item,
                                        vm = vm,
                                        onTap = {
                                            vm.selectAppForTrace(item.app.packageName)
                                            onOpenLiveReport()
                                        },
                                    )
                                }
                            }

                            if (filtered.others.isNotEmpty()) {
                                item(key = "section_all") {
                                    SectionHeader(
                                        text = "${filterMode.displayName.uppercase()} APPS (${filtered.others.size})",
                                        modifier = Modifier.padding(top = if (filtered.recents.isNotEmpty()) 6.dp else 0.dp),
                                    )
                                }
                                items(
                                    items = filtered.others,
                                    key = { "app:${it.app.packageName}" },
                                ) { item ->
                                    AppSelectorRow(
                                        item = item,
                                        vm = vm,
                                        onTap = {
                                            vm.selectAppForTrace(item.app.packageName)
                                            onOpenLiveReport()
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showManualDialog) {
        AlertDialog(
            onDismissRequest = { showManualDialog = false },
            containerColor = FridaColors.Surface,
            title = { Text("Manual Target Package") },
            text = {
                OutlinedTextField(
                    value = manualPackageDraft,
                    onValueChange = { manualPackageDraft = it },
                    label = { Text("Package Name") },
                    placeholder = { Text("com.example.app") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(
                    enabled = manualPackageDraft.trim().isNotEmpty(),
                    onClick = {
                        vm.selectAppForTrace(manualPackageDraft.trim())
                        showManualDialog = false
                        onOpenLiveReport()
                    },
                ) {
                    Text("Open Report", color = FridaColors.Primary)
                }
            },
            dismissButton = {
                TextButton(onClick = { showManualDialog = false }) {
                    Text("Cancel", color = FridaColors.TextMuted)
                }
            },
        )
    }

    if (showSessionsSheet) {
        SavedSessionsSheet(
            sessions = savedSessions,
            storageStats = sessionStorageStats,
            activeViewedSessionId = null,
            onDismiss = { showSessionsSheet = false },
            onRefresh = { vm.refreshSavedSessions() },
            onOpenSession = { sessionId ->
                showSessionsSheet = false
                vm.openSavedSession(sessionId)
                onOpenLiveReport()
            },
            onExportSession = { sessionId ->
                showSessionsSheet = false
                pendingExportSessionId = sessionId
                exportLauncher.launch(vm.suggestedExportFileName(sessionId))
            },
            onDeleteSession = { sessionId ->
                vm.deleteSavedSession(sessionId)
            },
            onClearAllSessions = {
                vm.clearSavedSessions()
            },
        )
    }
}

@Composable
private fun FridaServerDiagnosticsCard(
    diagnostics: ServerDiagnostics?,
    fallbackStatus: String,
    actionInProgress: String?,
    activePidCount: Int,
    onRefresh: () -> Unit,
    onStart: () -> Unit,
    onStop: () -> Unit,
) {
    val isBusy = actionInProgress != null
    val accentColor = when (diagnostics?.kind) {
        ServerHealthKind.RUNNING_LOOPBACK -> FridaColors.Primary
        ServerHealthKind.STOPPED, null -> FridaColors.Warning
        ServerHealthKind.ROOT_DENIED,
        ServerHealthKind.BINARY_MISSING,
        ServerHealthKind.VERSION_MISMATCH,
        ServerHealthKind.PORT_CONFLICT,
        ServerHealthKind.NON_LOOPBACK_BINDING,
        ServerHealthKind.ERROR,
        -> FridaColors.Danger
    }
    val borderColor = when (diagnostics?.kind) {
        ServerHealthKind.RUNNING_LOOPBACK -> FridaColors.Primary.copy(alpha = 0.4f)
        ServerHealthKind.STOPPED, null -> FridaColors.SurfaceBorder
        else -> FridaColors.DangerBorder
    }

    Surface(
        color = FridaColors.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, borderColor),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = FridaColors.Secondary,
                        )
                    } else {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(accentColor),
                        )
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        val headline = actionInProgress ?: diagnostics?.headline ?: fallbackStatus
                        val pidSuffix = if (diagnostics?.kind == ServerHealthKind.RUNNING_LOOPBACK) {
                            " · $activePidCount PIDs"
                        } else {
                            ""
                        }
                        Text(
                            text = "$headline$pidSuffix",
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = FontWeight.SemiBold,
                            color = if (isBusy) FridaColors.Secondary else accentColor,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = diagnostics?.detail ?: fallbackStatus,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.TextMuted,
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                IconButton(
                    onClick = onRefresh,
                    enabled = !isBusy,
                ) {
                    Icon(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = "Refresh frida-server health and running PIDs",
                        tint = if (isBusy) FridaColors.TextMuted else FridaColors.Secondary,
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Button(
                    onClick = onStart,
                    enabled = !isBusy && (diagnostics?.canStart == true),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = if (actionInProgress == "Starting...") "Starting..." else "Start Loopback",
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 1,
                    )
                }
                OutlinedButton(
                    onClick = onStop,
                    enabled = !isBusy && (diagnostics?.canStop == true),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = FridaColors.Danger,
                    ),
                    border = BorderStroke(
                        1.dp,
                        if (!isBusy && diagnostics?.canStop == true) {
                            FridaColors.Danger.copy(alpha = 0.7f)
                        } else {
                            FridaColors.SurfaceBorder
                        },
                    ),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = if (actionInProgress == "Stopping...") "Stopping..." else "Stop",
                        style = MaterialTheme.typography.labelMedium,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

@Composable
private fun SectionHeader(
    text: String,
    modifier: Modifier = Modifier,
) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelSmall,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        color = FridaColors.Secondary,
        modifier = modifier.padding(vertical = 2.dp, horizontal = 2.dp),
    )
}

@Composable
private fun AppSelectorRow(
    item: AppSelectorItem,
    vm: FridaScopeViewModel,
    onTap: () -> Unit,
) {
    val pkg = item.app.packageName
    var iconBitmap by remember(pkg) { mutableStateOf<Bitmap?>(vm.getCachedIcon(pkg)) }

    LaunchedEffect(pkg) {
        if (iconBitmap == null) {
            iconBitmap = vm.loadAppIcon(pkg)
        }
    }

    Surface(
        color = FridaColors.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(
            width = 1.dp,
            color = if (item.runningPid != null) FridaColors.Primary.copy(alpha = 0.45f) else FridaColors.SurfaceBorder,
        ),
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onTap),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            // Async cached launcher icon (40dp)
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(FridaColors.SurfaceElevated),
                contentAlignment = Alignment.Center,
            ) {
                val bmp = iconBitmap
                if (bmp != null) {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "${item.app.label} icon",
                        contentScale = ContentScale.Crop,
                        modifier = Modifier.fillMaxSize(),
                    )
                } else {
                    Text(
                        text = item.app.label.take(1).uppercase(),
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                        color = FridaColors.Secondary,
                    )
                }
            }

            Spacer(modifier = Modifier.width(12.dp))

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = item.app.label,
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = FridaColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Surface(
                        color = FridaColors.SurfaceElevated,
                        shape = RoundedCornerShape(4.dp),
                    ) {
                        Text(
                            text = if (item.app.isSystemApp) "System" else "User",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.TextMuted,
                            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }

                Text(
                    text = pkg,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )

                if (item.runningPid != null) {
                    Spacer(modifier = Modifier.height(2.dp))
                    Surface(
                        color = FridaColors.SuccessSurface,
                        shape = RoundedCornerShape(5.dp),
                        border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.6f)),
                    ) {
                        Text(
                            text = "Running · PID ${item.runningPid}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = FridaColors.Primary,
                            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
                        )
                    }
                }
            }
        }
    }
}
