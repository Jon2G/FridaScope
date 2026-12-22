package com.fridascope.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.fridascope.app.FridaScopeViewModel
import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.codeshare.CodeShareCatalog
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareSummary
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CodeShareScreen(
    vm: FridaScopeViewModel,
) {
    val library by vm.codeShareLibrary.collectAsStateWithLifecycle()
    val engineState by vm.engineState.collectAsStateWithLifecycle()
    val searchQuery by vm.codeShareSearchQuery.collectAsStateWithLifecycle()
    val searchResults by vm.codeShareSearchResults.collectAsStateWithLifecycle()
    val searching by vm.codeShareSearching.collectAsStateWithLifecycle()
    val busySlug by vm.codeShareBusySlug.collectAsStateWithLifecycle()
    val errorMsg by vm.codeShareError.collectAsStateWithLifecycle()
    val statusMsg by vm.codeShareStatusMessage.collectAsStateWithLifecycle()
    val previewScript by vm.codeSharePreviewScript.collectAsStateWithLifecycle()

    var selectedTab by remember { mutableIntStateOf(0) }
    var directImportDraft by remember { mutableStateOf("") }
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current

    val libraryBySlug = remember(library) {
        library.associateBy { it.fullSlug.lowercase() }
    }
    val enabledCount = remember(library) {
        library.count { it.enabled }
    }
    val scriptErrorsBySlug = remember(engineState.detections) {
        val map = LinkedHashMap<String, String>()
        for (det in engineState.detections) {
            if (det.kind == "script-error" && det.signal.startsWith("CodeShare: ")) {
                val slug = det.signal.removePrefix("CodeShare: ").trim().lowercase()
                val firstLine = det.detail.lineSequence().firstOrNull()?.trim().orEmpty()
                map[slug] = firstLine.ifEmpty { "Script runtime error" }
            }
        }
        map
    }

    LaunchedEffect(statusMsg) {
        val msg = statusMsg
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            vm.clearCodeShareStatusMessage()
        }
    }

    LaunchedEffect(selectedTab) {
        if (selectedTab == 1) {
            vm.ensureInitialCodeShareBrowseLoaded()
        }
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
            // Top bar
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Frida CodeShare",
                        style = MaterialTheme.typography.headlineSmall,
                        color = FridaColors.TextPrimary,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "codeshare.frida.re · $enabledCount active · ${library.size} saved",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (enabledCount > 0) FridaColors.Primary else FridaColors.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            // Tabs: Recommended | Search | Library (N)
            TabRow(
                selectedTabIndex = selectedTab,
                containerColor = FridaColors.Surface,
                contentColor = FridaColors.Primary,
                indicator = { tabPositions ->
                    if (selectedTab < tabPositions.size) {
                        TabRowDefaults.SecondaryIndicator(
                            modifier = Modifier.tabIndicatorOffset(tabPositions[selectedTab]),
                            color = FridaColors.Primary,
                        )
                    }
                },
            ) {
                Tab(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    text = {
                        Text(
                            text = "Recommended",
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
                Tab(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    text = {
                        Text(
                            text = "Search",
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
                Tab(
                    selected = selectedTab == 2,
                    onClick = { selectedTab = 2 },
                    text = {
                        Text(
                            text = "Library (${library.size})",
                            style = MaterialTheme.typography.labelMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    },
                )
            }

            if (!errorMsg.isNullOrBlank()) {
                Surface(
                    color = FridaColors.DangerSurface,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, FridaColors.DangerBorder),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = Icons.Default.Warning,
                            contentDescription = "Error",
                            tint = FridaColors.Danger,
                            modifier = Modifier.size(16.dp),
                        )
                        Text(
                            text = errorMsg.orEmpty(),
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextPrimary,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            when (selectedTab) {
                0 -> {
                    // Curated Recommended catalog
                    LazyColumn(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        contentPadding = PaddingValues(bottom = 14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        item(key = "recommended_banner") {
                            Surface(
                                color = FridaColors.Surface,
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "Curated community scripts from codeshare.frida.re. Enabled scripts attach alongside FridaScope's built-in hooks on your next trace (Frida 17 Java/Module compatibility enabled).",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = FridaColors.TextMuted,
                                    modifier = Modifier.padding(10.dp),
                                )
                            }
                        }
                        items(
                            items = CodeShareCatalog.RECOMMENDED,
                            key = { "rec:${it.fullSlug}" },
                        ) { summary ->
                            val cached = libraryBySlug[summary.fullSlug.lowercase()]
                            val isBusy = busySlug.equals(summary.fullSlug, ignoreCase = true)
                            CodeShareSummaryCard(
                                summary = summary,
                                cached = cached,
                                isBusy = isBusy,
                                onInspect = { vm.inspectCodeShareSummary(summary) },
                                onFetchAndEnable = {
                                    vm.fetchCodeShareScript(summary.fullSlug, enableImmediately = true)
                                },
                                onToggleEnabled = { enabled ->
                                    vm.toggleCodeShareEnabled(summary.fullSlug, enabled)
                                },
                            )
                        }
                    }
                }

                1 -> {
                    // Search + Quick Topics + Direct Import
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        // Direct import by owner/slug, URL, or `frida --codeshare ...`
                        val directSlugValid = remember(directImportDraft) {
                            CodeShareClient.parseSlug(directImportDraft) != null
                        }
                        Surface(
                            color = FridaColors.Surface,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = "DIRECT IMPORT (owner/slug, URL, or --codeshare)",
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    fontWeight = FontWeight.Bold,
                                    color = FridaColors.Secondary,
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    OutlinedTextField(
                                        value = directImportDraft,
                                        onValueChange = { directImportDraft = it },
                                        placeholder = { Text("ravanmalik13/bypass-all-root-detection--methods") },
                                        singleLine = true,
                                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                        keyboardActions = KeyboardActions(
                                            onDone = {
                                                if (directSlugValid) {
                                                    vm.fetchCodeShareScript(directImportDraft, enableImmediately = true)
                                                    directImportDraft = ""
                                                }
                                            },
                                        ),
                                        modifier = Modifier.weight(1f),
                                    )
                                    Button(
                                        onClick = {
                                            vm.fetchCodeShareScript(directImportDraft, enableImmediately = true)
                                            directImportDraft = ""
                                        },
                                        enabled = directSlugValid && busySlug == null,
                                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 10.dp),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Default.Add,
                                            contentDescription = "Import",
                                            modifier = Modifier.size(16.dp),
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text("Import", style = MaterialTheme.typography.labelMedium)
                                    }
                                }
                            }
                        }

                        // Live search bar
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            OutlinedTextField(
                                value = searchQuery,
                                onValueChange = { vm.updateCodeShareSearchQuery(it) },
                                placeholder = { Text("Search codeshare.frida.re...") },
                                leadingIcon = {
                                    Icon(
                                        imageVector = Icons.Default.Search,
                                        contentDescription = null,
                                        tint = FridaColors.TextMuted,
                                    )
                                },
                                trailingIcon = {
                                    if (searchQuery.isNotEmpty()) {
                                        IconButton(onClick = { vm.updateCodeShareSearchQuery("") }) {
                                            Icon(
                                                imageVector = Icons.Default.Close,
                                                contentDescription = "Clear search",
                                                tint = FridaColors.TextMuted,
                                            )
                                        }
                                    }
                                },
                                singleLine = true,
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                                keyboardActions = KeyboardActions(
                                    onSearch = { vm.searchCodeShare() },
                                ),
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                onClick = { vm.searchCodeShare() },
                                enabled = !searching,
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 12.dp),
                            ) {
                                Text("Go", style = MaterialTheme.typography.labelMedium)
                            }
                        }

                        // Quick topic filter chips
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            CodeShareCatalog.QUICK_SEARCH_TOPICS.forEach { topic ->
                                val active = (topic.equals("Popular", ignoreCase = true) && searchQuery.isBlank()) ||
                                    searchQuery.equals(topic, ignoreCase = true)
                                FilterChip(
                                    selected = active,
                                    onClick = {
                                        vm.updateCodeShareSearchQuery(
                                            if (topic.equals("Popular", ignoreCase = true)) "" else topic,
                                        )
                                        vm.searchCodeShare(topic)
                                    },
                                    label = { Text(topic, style = MaterialTheme.typography.labelSmall) },
                                )
                            }
                        }

                        if (searching) {
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentAlignment = Alignment.Center,
                            ) {
                                Column(
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    CircularProgressIndicator(color = FridaColors.Primary)
                                    Text(
                                        text = "Searching codeshare.frida.re...",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = FridaColors.TextMuted,
                                    )
                                }
                            }
                        } else if (searchResults.isEmpty()) {
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = "Tap a topic above or enter a search query to browse CodeShare.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = FridaColors.TextMuted,
                                )
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier
                                    .weight(1f)
                                    .fillMaxWidth(),
                                contentPadding = PaddingValues(bottom = 14.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                item(key = "search_count") {
                                    Text(
                                        text = "${searchResults.size} scripts found",
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = FridaColors.TextMuted,
                                    )
                                }
                                items(
                                    items = searchResults,
                                    key = { "res:${it.fullSlug}" },
                                ) { summary ->
                                    val cached = libraryBySlug[summary.fullSlug.lowercase()]
                                    val isBusy = busySlug.equals(summary.fullSlug, ignoreCase = true)
                                    CodeShareSummaryCard(
                                        summary = summary,
                                        cached = cached,
                                        isBusy = isBusy,
                                        onInspect = { vm.inspectCodeShareSummary(summary) },
                                        onFetchAndEnable = {
                                            vm.fetchCodeShareScript(summary.fullSlug, enableImmediately = true)
                                        },
                                        onToggleEnabled = { enabled ->
                                            vm.toggleCodeShareEnabled(summary.fullSlug, enabled)
                                        },
                                    )
                                }
                            }
                        }
                    }
                }

                2 -> {
                    // Local cached library
                    if (library.isEmpty()) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            contentAlignment = Alignment.Center,
                        ) {
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                                modifier = Modifier.padding(24.dp),
                            ) {
                                Text(
                                    text = "No CodeShare scripts saved yet",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = FridaColors.TextPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = "Browse Recommended or Search to download scripts locally for offline reuse.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = FridaColors.TextMuted,
                                )
                                OutlinedButton(onClick = { selectedTab = 0 }) {
                                    Text("View Recommended")
                                }
                            }
                        }
                    } else {
                        LazyColumn(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxWidth(),
                            contentPadding = PaddingValues(bottom = 14.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            items(
                                items = library,
                                key = { "lib:${it.fullSlug}" },
                            ) { script ->
                                val isBusy = busySlug.equals(script.fullSlug, ignoreCase = true)
                                CachedCodeShareCard(
                                    script = script,
                                    isBusy = isBusy,
                                    lastErrorSummary = scriptErrorsBySlug[script.fullSlug.lowercase()],
                                    onToggleEnabled = { enabled ->
                                        vm.toggleCodeShareEnabled(script.fullSlug, enabled)
                                    },
                                    onInspect = { vm.inspectCachedCodeShareScript(script) },
                                    onRefresh = {
                                        vm.fetchCodeShareScript(
                                            rawInput = script.fullSlug,
                                            enableImmediately = script.enabled,
                                        )
                                    },
                                    onDelete = { vm.deleteCodeShareScript(script.fullSlug) },
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    val activePreview = previewScript
    if (activePreview != null) {
        CodeSharePreviewDialog(
            script = activePreview,
            onDismiss = { vm.closeCodeSharePreview() },
            onToggleEnabled = { enabled ->
                vm.toggleCodeShareEnabled(activePreview.fullSlug, enabled)
            },
            onCopyUrl = {
                clipboard.setText(AnnotatedString(activePreview.webUrl))
                scope.launch {
                    snackbarHostState.showSnackbar("Copied ${activePreview.webUrl}")
                }
            },
            onDelete = {
                vm.deleteCodeShareScript(activePreview.fullSlug)
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CodeShareSummaryCard(
    summary: CodeShareSummary,
    cached: CachedCodeShareScript?,
    isBusy: Boolean,
    onInspect: () -> Unit,
    onFetchAndEnable: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
) {
    val isSaved = cached != null
    val isEnabled = cached?.enabled == true
    val borderColor = when {
        isEnabled -> FridaColors.Primary.copy(alpha = 0.65f)
        isSaved -> FridaColors.Secondary.copy(alpha = 0.45f)
        else -> FridaColors.SurfaceBorder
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
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = summary.title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    color = FridaColors.TextPrimary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (summary.recommended) {
                    Spacer(modifier = Modifier.width(6.dp))
                    Icon(
                        imageVector = Icons.Default.Star,
                        contentDescription = "Recommended",
                        tint = FridaColors.Warning,
                        modifier = Modifier.size(16.dp),
                    )
                }
            }

            Text(
                text = summary.fullSlug,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
                color = FridaColors.Secondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (summary.category.isNotBlank()) {
                    MetaBadge(text = summary.category, color = Color(0xFF80CBC4))
                }
                if (summary.likes.isNotBlank()) {
                    MetaBadge(text = "♥ ${summary.likes}", color = FridaColors.TextMuted)
                }
                if (summary.views.isNotBlank()) {
                    MetaBadge(text = "${summary.views} views", color = FridaColors.TextMuted)
                }
                if (isEnabled) {
                    MetaBadge(text = "ACTIVE", color = FridaColors.Primary)
                } else if (isSaved) {
                    MetaBadge(text = "SAVED", color = FridaColors.Secondary)
                }
            }

            if (summary.description.isNotBlank()) {
                Text(
                    text = summary.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                    maxLines = 3,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    onClick = onInspect,
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = if (isSaved) "View Source" else "Inspect",
                        style = MaterialTheme.typography.labelMedium,
                    )
                }

                if (isBusy) {
                    OutlinedButton(
                        onClick = {},
                        enabled = false,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1.2f),
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = FridaColors.Primary,
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Fetching...", style = MaterialTheme.typography.labelMedium)
                    }
                } else if (isEnabled) {
                    OutlinedButton(
                        onClick = { onToggleEnabled(false) },
                        border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.7f)),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1.2f),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Check,
                            contentDescription = "Enabled",
                            tint = FridaColors.Primary,
                            modifier = Modifier.size(15.dp),
                        )
                        Spacer(modifier = Modifier.width(4.dp))
                        Text(
                            text = "Enabled",
                            color = FridaColors.Primary,
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                } else if (isSaved) {
                    Button(
                        onClick = { onToggleEnabled(true) },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1.2f),
                    ) {
                        Text("Enable", style = MaterialTheme.typography.labelMedium)
                    }
                } else {
                    Button(
                        onClick = onFetchAndEnable,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        modifier = Modifier.weight(1.2f),
                    ) {
                        Text("Fetch & Enable", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CachedCodeShareCard(
    script: CachedCodeShareScript,
    isBusy: Boolean,
    lastErrorSummary: String? = null,
    onToggleEnabled: (Boolean) -> Unit,
    onInspect: () -> Unit,
    onRefresh: () -> Unit,
    onDelete: () -> Unit,
) {
    val hasError = !lastErrorSummary.isNullOrBlank()
    Surface(
        color = FridaColors.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(
            1.dp,
            when {
                hasError -> FridaColors.DangerBorder
                script.enabled -> FridaColors.Primary.copy(alpha = 0.65f)
                else -> FridaColors.SurfaceBorder
            },
        ),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                    Text(
                        text = script.projectName,
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                        color = FridaColors.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = script.fullSlug,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.Secondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Switch(
                    checked = script.enabled,
                    onCheckedChange = onToggleEnabled,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = FridaColors.Background,
                        checkedTrackColor = FridaColors.Primary,
                        uncheckedThumbColor = FridaColors.TextMuted,
                        uncheckedTrackColor = FridaColors.SurfaceElevated,
                    ),
                )
            }

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                if (script.fridaVersion.isNotBlank()) {
                    MetaBadge(text = "Frida ${script.fridaVersion}", color = FridaColors.TextMuted)
                }
                if (script.likes.isNotBlank()) {
                    MetaBadge(text = "♥ ${script.likes}", color = FridaColors.TextMuted)
                }
                MetaBadge(
                    text = "${script.source.length} chars",
                    color = FridaColors.TextMuted,
                )
                if (hasError) {
                    MetaBadge(
                        text = "FAILED IN LAST TRACE",
                        color = FridaColors.Danger,
                    )
                }
            }

            if (hasError) {
                Text(
                    text = lastErrorSummary.orEmpty(),
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    color = Color(0xFFFF8A80),
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            if (script.description.isNotBlank()) {
                Text(
                    text = script.description,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedButton(
                    onClick = onInspect,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Inspect Source", style = MaterialTheme.typography.labelMedium)
                }
                IconButton(
                    onClick = onRefresh,
                    enabled = !isBusy,
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = FridaColors.Secondary,
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Default.Refresh,
                            contentDescription = "Refresh script from CodeShare",
                            tint = FridaColors.Secondary,
                        )
                    }
                }
                IconButton(onClick = onDelete) {
                    Icon(
                        imageVector = Icons.Default.Delete,
                        contentDescription = "Remove script from library",
                        tint = FridaColors.Danger,
                    )
                }
            }
        }
    }
}

@Composable
private fun CodeSharePreviewDialog(
    script: CachedCodeShareScript,
    onDismiss: () -> Unit,
    onToggleEnabled: (Boolean) -> Unit,
    onCopyUrl: () -> Unit,
    onDelete: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = FridaColors.Surface,
        title = {
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = script.projectName,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                    color = FridaColors.TextPrimary,
                )
                Text(
                    text = script.fullSlug,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    color = FridaColors.Secondary,
                )
            }
        },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (script.description.isNotBlank()) {
                    Text(
                        text = script.description,
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextPrimary,
                    )
                }
                val metaParts = buildList {
                    if (script.fridaVersion.isNotBlank()) add("Frida ${script.fridaVersion}")
                    if (script.likes.isNotBlank()) add("♥ ${script.likes}")
                    add("${script.source.lines().size} lines")
                }.joinToString(" · ")
                Text(
                    text = metaParts,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    color = FridaColors.TextMuted,
                )
                Text(
                    text = script.webUrl,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    color = FridaColors.Primary,
                    modifier = Modifier.clickable(onClick = onCopyUrl),
                )
                Surface(
                    color = FridaColors.SurfaceElevated,
                    shape = RoundedCornerShape(6.dp),
                    border = BorderStroke(1.dp, FridaColors.Warning.copy(alpha = 0.4f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Third-party JavaScript runs inside the target process. Inspect source before enabling.",
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.Warning,
                        modifier = Modifier.padding(8.dp),
                    )
                }
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 140.dp, max = 300.dp)
                        .background(FridaColors.Background, RoundedCornerShape(8.dp))
                        .padding(8.dp)
                        .verticalScroll(rememberScrollState())
                        .horizontalScroll(rememberScrollState()),
                ) {
                    SelectionContainer {
                        Text(
                            text = script.source,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextPrimary,
                        )
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onToggleEnabled(!script.enabled) },
                colors = if (script.enabled) {
                    ButtonDefaults.buttonColors(
                        containerColor = FridaColors.SurfaceElevated,
                        contentColor = FridaColors.TextPrimary,
                    )
                } else {
                    ButtonDefaults.buttonColors(
                        containerColor = FridaColors.Primary,
                        contentColor = FridaColors.Background,
                    )
                },
            ) {
                Text(if (script.enabled) "Disable" else "Enable for Traces")
            }
        },
        dismissButton = {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = onDelete) {
                    Text("Remove", color = FridaColors.Danger)
                }
                TextButton(onClick = onDismiss) {
                    Text("Close", color = FridaColors.TextMuted)
                }
            }
        },
    )
}

@Composable
private fun MetaBadge(
    text: String,
    color: Color,
) {
    Surface(
        color = FridaColors.SurfaceElevated,
        shape = RoundedCornerShape(4.dp),
    ) {
        Text(
            text = text,
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
        )
    }
}
