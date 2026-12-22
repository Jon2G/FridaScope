package com.fridascope.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.fridascope.app.EventDetailTab
import com.fridascope.app.FridaScopeViewModel
import com.fridascope.app.classifyFileStorageZone
import com.fridascope.app.decodePosixOpenFlags
import com.fridascope.app.extractRequestHeaders
import com.fridascope.app.formatByteCount
import com.fridascope.app.formatEventAsJson
import com.fridascope.app.hasCallStack
import com.fridascope.app.isProxyCapturedEvent
import com.fridascope.app.parseCallStackFrames
import com.fridascope.app.parseHeaderLines
import com.fridascope.app.parseIntentExtras
import com.fridascope.app.parseQueryParams
import com.fridascope.app.resolveNetworkCaptureSource
import com.fridascope.app.tabsForCategory
import com.fridascope.app.tryPrettyFormatJson
import com.fridascope.engine.model.TraceEvent
import kotlinx.coroutines.launch
import java.io.File
import java.util.Locale

@Composable
fun EventDetailScreen(
    vm: FridaScopeViewModel,
    onBack: () -> Unit,
    debugDetailTabIndex: Int = 0,
    debugDetailTabSignal: Int = 0,
) {
    val selected by vm.selectedEventDetail.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    val detail = selected
    if (detail == null) {
        Scaffold(containerColor = FridaColors.Background) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                OutlinedButton(onClick = onBack) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                    )
                    Text("Back")
                }
                Text(
                    text = "No event selected.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = FridaColors.TextMuted,
                )
            }
        }
        return
    }

    val event = detail.event
    val sessionId = detail.sessionId
    val tabs = remember(event.category) { tabsForCategory(event.category) }
    var selectedTabIndex by remember(event) { mutableIntStateOf(0) }
    LaunchedEffect(debugDetailTabSignal, event) {
        if (debugDetailTabSignal > 0) {
            selectedTabIndex = debugDetailTabIndex.coerceIn(0, (tabs.size - 1).coerceAtLeast(0))
        }
    }
    val safeTabIndex = selectedTabIndex.coerceIn(0, (tabs.size - 1).coerceAtLeast(0))
    val activeTab = tabs[safeTabIndex]

    var fullRequestBody by remember(event) { mutableStateOf<String?>(null) }
    var loadingRequestBody by remember(event) { mutableStateOf(false) }
    var fullResponseBody by remember(event) { mutableStateOf<String?>(null) }
    var loadingResponseBody by remember(event) { mutableStateOf(false) }

    val catColor = categoryAccentColor(event.category)

    val copyToClipboard: (String, String) -> Unit = { label, text ->
        clipboard.setText(AnnotatedString(text))
        scope.launch {
            snackbarHostState.showSnackbar("Copied $label")
        }
    }

    Scaffold(
        containerColor = FridaColors.Background,
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            // Top Bar
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = onBack,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = "Back to Report",
                        )
                        Text("Report", style = MaterialTheme.typography.labelMedium)
                    }

                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = event.api,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                            style = MaterialTheme.typography.titleSmall,
                            color = FridaColors.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Surface(
                                color = catColor.copy(alpha = 0.18f),
                                shape = RoundedCornerShape(4.dp),
                            ) {
                                Text(
                                    text = event.category,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = catColor,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp),
                                )
                            }
                            Text(
                                text = String.format(Locale.US, "%.3fs · x%d", event.t, event.count),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = FridaColors.TextMuted,
                            )
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            val json = formatEventAsJson(
                                event = event,
                                hydratedRequestBody = fullRequestBody,
                                hydratedResponseBody = fullResponseBody,
                            )
                            copyToClipboard("event JSON", json)
                        },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Text("Copy JSON", style = MaterialTheme.typography.labelMedium)
                    }
                }
            }

            // Category-specific TabRow
            TabRow(
                selectedTabIndex = safeTabIndex,
                containerColor = FridaColors.Surface,
                contentColor = catColor,
                indicator = { tabPositions ->
                    if (safeTabIndex < tabPositions.size) {
                        TabRowDefaults.SecondaryIndicator(
                            modifier = Modifier.tabIndicatorOffset(tabPositions[safeTabIndex]),
                            color = catColor,
                        )
                    }
                },
            ) {
                tabs.forEachIndexed { idx, tab ->
                    Tab(
                        selected = idx == safeTabIndex,
                        onClick = { selectedTabIndex = idx },
                        text = {
                            Text(
                                text = tab.label,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = if (idx == safeTabIndex) FontWeight.Bold else FontWeight.Normal,
                                color = if (idx == safeTabIndex) catColor else FridaColors.TextMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        },
                    )
                }
            }

            // Active Tab Content
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                when (activeTab) {
                    EventDetailTab.OVERVIEW -> EventOverviewTab(
                        event = event,
                        onCopy = copyToClipboard,
                    )
                    EventDetailTab.REQUEST -> NetworkPayloadTab(
                        title = "Request",
                        headers = extractRequestHeaders(event.args),
                        bodyPreview = event.args["request_body"],
                        fullBody = fullRequestBody,
                        loadingFullBody = loadingRequestBody,
                        bodyTruncated = event.args["request_body_truncated"] == "true",
                        bodyId = event.args["request_body_id"],
                        sessionId = sessionId,
                        contentType = event.args["request_content_type"],
                        bodyBytes = event.args["request_body_bytes"],
                        nativePreview = event.args["preview"],
                        onLoadFullBody = { sid, bid ->
                            if (loadingRequestBody) return@NetworkPayloadTab
                            loadingRequestBody = true
                            scope.launch {
                                val loaded = vm.loadFullBody(sid, bid)
                                loadingRequestBody = false
                                if (loaded != null) {
                                    fullRequestBody = loaded.bodyText
                                } else {
                                    snackbarHostState.showSnackbar("Full body not found in local DB")
                                }
                            }
                        },
                        onCopy = copyToClipboard,
                    )
                    EventDetailTab.RESPONSE -> NetworkPayloadTab(
                        title = "Response",
                        statusCode = event.args["status"],
                        statusMessage = event.args["status_message"],
                        headers = parseHeaderLines(event.args["response_headers"]),
                        bodyPreview = event.args["response_body"],
                        fullBody = fullResponseBody,
                        loadingFullBody = loadingResponseBody,
                        bodyTruncated = event.args["response_body_truncated"] == "true",
                        bodyId = event.args["response_body_id"],
                        sessionId = sessionId,
                        contentType = event.args["response_content_type"],
                        bodyBytes = event.args["response_body_bytes"],
                        nativePreview = null,
                        onLoadFullBody = { sid, bid ->
                            if (loadingResponseBody) return@NetworkPayloadTab
                            loadingResponseBody = true
                            scope.launch {
                                val loaded = vm.loadFullBody(sid, bid)
                                loadingResponseBody = false
                                if (loaded != null) {
                                    fullResponseBody = loaded.bodyText
                                } else {
                                    snackbarHostState.showSnackbar("Full body not found in local DB")
                                }
                            }
                        },
                        onCopy = copyToClipboard,
                    )
                    EventDetailTab.FLAGS_PATH -> FileFlagsPathTab(
                        event = event,
                        onCopy = copyToClipboard,
                    )
                    EventDetailTab.PARAMETERS -> CategoryParametersTab(
                        event = event,
                        onCopy = copyToClipboard,
                    )
                    EventDetailTab.EXTRAS_PARCEL -> IpcExtrasTab(
                        event = event,
                        onCopy = copyToClipboard,
                    )
                    EventDetailTab.RAW -> RawEventJsonTab(
                        event = event,
                        hydratedRequestBody = fullRequestBody,
                        hydratedResponseBody = fullResponseBody,
                        onCopy = copyToClipboard,
                    )
                }
                Spacer(modifier = Modifier.height(12.dp))
            }
        }
    }
}

@Composable
private fun EventOverviewTab(
    event: TraceEvent,
    onCopy: (String, String) -> Unit,
) {
    when (event.category.lowercase(Locale.US)) {
        "network" -> NetworkOverviewContent(event = event, onCopy = onCopy)
        "file" -> FileOverviewContent(event = event, onCopy = onCopy)
        "crypto" -> CryptoOverviewContent(event = event)
        "ipc" -> IpcOverviewContent(event = event)
        "location" -> LocationOverviewContent(event = event, onCopy = onCopy)
        "lifecycle" -> LifecycleOverviewContent(event = event)
        else -> KeyValueSectionCard(
            title = "Event Arguments",
            rows = event.args.entries.map { it.key to it.value },
            emptyText = "No arguments recorded.",
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun NetworkOverviewContent(
    event: TraceEvent,
    onCopy: (String, String) -> Unit,
) {
    val args = event.args
    val method = args["method"].orEmpty()
    val status = args["status"].orEmpty()
    val statusMessage = args["status_message"].orEmpty()
    val url = args["url"].orEmpty()
    val host = args["host"].orEmpty()
    val durationMs = args["duration_ms"].orEmpty()
    val error = args["error"].orEmpty()
    val reqSize = formatByteCount(args["request_body_bytes"])
    val resSize = formatByteCount(args["response_body_bytes"])
    val isProxy = isProxyCapturedEvent(event)
    val rawCallStack = args["call_stack"] ?: args["stack_trace"]
    val callStackFrames = remember(rawCallStack) { parseCallStackFrames(rawCallStack) }
    val hasStack = hasCallStack(event)
    val threadName = args["thread_name"].orEmpty()
    val callerApi = args["caller_api"].orEmpty()
    val correlationConfidence = args["correlation_confidence"].orEmpty()
    val statusDisplay = buildString {
        if (status.isNotEmpty()) {
            append("HTTP ")
            append(status)
            if (statusMessage.isNotEmpty()) {
                append(' ')
                append(statusMessage)
            }
        }
    }

    // Status + Method + Source/Stack pill strip
    if (method.isNotEmpty() || status.isNotEmpty() || durationMs.isNotEmpty() ||
        reqSize != null || resSize != null || isProxy || hasStack
    ) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (isProxy) {
                BadgeChip(text = "PROXY", color = FridaColors.Primary)
            }
            if (hasStack) {
                BadgeChip(text = "STACK", color = Color(0xFFCE93D8))
            }
            if (method.isNotEmpty()) {
                BadgeChip(text = method, color = FridaColors.Secondary)
            }
            if (statusDisplay.isNotEmpty()) {
                BadgeChip(text = statusDisplay, color = httpStatusColor(status))
            }
            if (durationMs.isNotEmpty()) {
                BadgeChip(text = "${durationMs} ms", color = FridaColors.TextMuted)
            }
            if (reqSize != null) {
                BadgeChip(text = "Req $reqSize", color = FridaColors.Primary)
            }
            if (resSize != null) {
                BadgeChip(text = "Res $resSize", color = FridaColors.Primary)
            }
        }
    }

    if (error.isNotEmpty()) {
        Surface(
            color = FridaColors.DangerSurface,
            shape = RoundedCornerShape(8.dp),
            border = BorderStroke(1.dp, FridaColors.DangerBorder),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = "Error: $error",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFFF8A80),
                modifier = Modifier.padding(10.dp),
            )
        }
    }

    if (url.isNotEmpty()) {
        SectionSurface(
            title = "URL",
            actionLabel = "Copy",
            onAction = { onCopy("URL", url) },
        ) {
            SelectionContainer {
                Text(
                    text = url,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextPrimary,
                )
            }
        }
    }

    val summaryRows = buildList {
        add("API" to event.api)
        add("Source" to resolveNetworkCaptureSource(event))
        args["scheme"]?.takeIf { it.isNotEmpty() }?.let { add("Scheme" to it.uppercase(Locale.US)) }
        if (status.isNotEmpty()) {
            add("HTTP Status" to if (statusMessage.isNotEmpty()) "$status $statusMessage" else status)
        }
        if (host.isNotEmpty()) add("Host" to host)
        args["family"]?.takeIf { it.isNotEmpty() }?.let { add("Address Family" to it) }
        args["port"]?.takeIf { it.isNotEmpty() }?.let { add("Port" to it) }
        args["fd"]?.takeIf { it.isNotEmpty() }?.let { add("File Descriptor" to it) }
        args["len"]?.takeIf { it.isNotEmpty() }?.let { add("Buffer Bytes" to it) }
        args["proxy"]?.takeIf { it.isNotEmpty() }?.let { add("Proxy" to it) }
        args["request_content_type"]?.takeIf { it.isNotEmpty() }?.let { add("Request Content-Type" to it) }
        args["response_content_type"]?.takeIf { it.isNotEmpty() }?.let { add("Response Content-Type" to it) }
    }
    KeyValueSectionCard(title = "Connection & Summary", rows = summaryRows, emptyText = "No summary metadata.")

    if (callStackFrames.isNotEmpty()) {
        val stackCopyText = remember(callStackFrames) { callStackFrames.joinToString("\n") }
        SectionSurface(
            title = "Call Stack Trace (${callStackFrames.size} frames)",
            actionLabel = "Copy Stack",
            onAction = { onCopy("call stack", stackCopyText) },
        ) {
            if (threadName.isNotEmpty() || callerApi.isNotEmpty() || correlationConfidence.isNotEmpty()) {
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    if (threadName.isNotEmpty()) {
                        BadgeChip(text = "thread: $threadName", color = FridaColors.Secondary)
                    }
                    if (callerApi.isNotEmpty()) {
                        BadgeChip(text = "hook: $callerApi", color = FridaColors.Primary)
                    }
                    if (correlationConfidence.isNotEmpty()) {
                        BadgeChip(text = "match: $correlationConfidence", color = Color(0xFFCE93D8))
                    }
                }
            }
            SelectionContainer {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(FridaColors.Background, RoundedCornerShape(8.dp))
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                ) {
                    callStackFrames.forEachIndexed { idx, frame ->
                        Text(
                            text = String.format(Locale.US, "#%02d %s", idx, frame),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (idx == 0) FridaColors.Primary else FridaColors.TextPrimary,
                        )
                    }
                }
            }
        }
    }

    val queryParams = remember(url) { parseQueryParams(url) }
    if (queryParams.isNotEmpty()) {
        KeyValueSectionCard(
            title = "Query Parameters (${queryParams.size})",
            rows = queryParams,
            emptyText = "None",
        )
    }
}

@Composable
private fun NetworkPayloadTab(
    title: String,
    statusCode: String? = null,
    statusMessage: String? = null,
    headers: List<Pair<String, String>>,
    bodyPreview: String?,
    fullBody: String?,
    loadingFullBody: Boolean,
    bodyTruncated: Boolean,
    bodyId: String?,
    sessionId: String?,
    contentType: String?,
    bodyBytes: String?,
    nativePreview: String?,
    onLoadFullBody: (String, String) -> Unit,
    onCopy: (String, String) -> Unit,
) {
    val activeBody = fullBody ?: bodyPreview ?: nativePreview
    val isFullLoaded = fullBody != null
    val prettyFormatted = remember(activeBody) { tryPrettyFormatJson(activeBody) }
    var showPretty by remember(activeBody) { mutableStateOf(prettyFormatted != null) }

    if (!statusCode.isNullOrBlank()) {
        val statusText = if (!statusMessage.isNullOrBlank()) {
            "HTTP $statusCode $statusMessage"
        } else {
            "HTTP $statusCode"
        }
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = "Status:",
                style = MaterialTheme.typography.labelMedium,
                color = FridaColors.TextMuted,
            )
            BadgeChip(text = statusText, color = httpStatusColor(statusCode))
        }
    }

    KeyValueSectionCard(
        title = "$title Headers (${headers.size})",
        rows = headers,
        emptyText = "No $title headers captured for this event.",
    )

    // Body / Payload Card
    Surface(
        color = FridaColors.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (title == "Request") "Request Payload" else "Response Body",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold,
                        color = FridaColors.TextPrimary,
                    )
                    val metaParts = buildList {
                        contentType?.takeIf { it.isNotBlank() }?.let { add(it.substringBefore(';').trim()) }
                        formatByteCount(bodyBytes)?.let { add(it) }
                        if (isFullLoaded) add("full body loaded")
                    }
                    if (metaParts.isNotEmpty()) {
                        Text(
                            text = metaParts.joinToString(" · "),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isFullLoaded) FridaColors.Primary else FridaColors.TextMuted,
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (prettyFormatted != null) {
                        TextButton(
                            onClick = { showPretty = !showPretty },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = if (showPretty) "Raw" else "Pretty",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = FridaColors.Secondary,
                            )
                        }
                    }
                    if (!activeBody.isNullOrEmpty()) {
                        TextButton(
                            onClick = {
                                val textToCopy = if (showPretty && prettyFormatted != null) prettyFormatted else activeBody
                                onCopy("$title body", textToCopy)
                            },
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = "Copy",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = FridaColors.Primary,
                            )
                        }
                    }
                }
            }

            if (activeBody.isNullOrEmpty()) {
                Text(
                    text = "No $title body captured for this event.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )
            } else {
                val displayedText = if (showPretty && prettyFormatted != null) prettyFormatted else activeBody
                SelectionContainer {
                    Text(
                        text = displayedText,
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextPrimary,
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(FridaColors.Background, RoundedCornerShape(8.dp))
                            .padding(10.dp),
                    )
                }
            }

            // Show Full Body button when body was truncated to 4 KB preview and stored in SQLite
            if (bodyTruncated && !isFullLoaded && !bodyId.isNullOrBlank() && !sessionId.isNullOrBlank()) {
                val sizeLabel = formatByteCount(bodyBytes)?.let { " ($it)" }.orEmpty()
                Surface(
                    color = FridaColors.PausedSurface,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, FridaColors.Warning.copy(alpha = 0.5f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Showing 4 KB preview",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.Warning,
                            modifier = Modifier.weight(1f),
                        )
                        Button(
                            onClick = { onLoadFullBody(sessionId, bodyId) },
                            enabled = !loadingFullBody,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = FridaColors.Primary,
                                contentColor = FridaColors.Background,
                            ),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        ) {
                            Text(
                                text = if (loadingFullBody) "Loading..." else "Show Full Body$sizeLabel",
                                style = MaterialTheme.typography.labelSmall,
                                fontWeight = FontWeight.Bold,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun FileOverviewContent(
    event: TraceEvent,
    onCopy: (String, String) -> Unit,
) {
    val path = event.args["path"].orEmpty()
    val flags = event.args["flags"]
    val decodedFlags = remember(flags) { decodePosixOpenFlags(flags) }
    val mode = decodedFlags.firstOrNull() ?: "Unknown"

    if (path.isNotEmpty()) {
        SectionSurface(
            title = "File Path",
            actionLabel = "Copy",
            onAction = { onCopy("file path", path) },
        ) {
            SelectionContainer {
                Text(
                    text = path,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextPrimary,
                )
            }
        }
    }

    KeyValueSectionCard(
        title = "Access Summary",
        rows = listOf(
            "API" to event.api,
            "Access Mode" to mode,
            "Storage Zone" to classifyFileStorageZone(path),
            "Raw Flags" to (flags ?: "-"),
        ),
        emptyText = "No file details.",
    )
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FileFlagsPathTab(
    event: TraceEvent,
    onCopy: (String, String) -> Unit,
) {
    val path = event.args["path"].orEmpty()
    val file = remember(path) { if (path.isNotEmpty()) File(path) else null }
    val decodedFlags = remember(event.args["flags"]) { decodePosixOpenFlags(event.args["flags"]) }

    KeyValueSectionCard(
        title = "Path Breakdown",
        rows = listOf(
            "Filename" to (file?.name ?: "-"),
            "Parent Directory" to (file?.parent ?: "-"),
            "Storage Zone" to classifyFileStorageZone(path),
        ),
        emptyText = "No path available.",
    )

    SectionSurface(
        title = "Decoded POSIX Flags (${event.args["flags"] ?: "-"})",
        actionLabel = if (decodedFlags.isNotEmpty()) "Copy" else null,
        onAction = { onCopy("flags", decodedFlags.joinToString(" | ")) },
    ) {
        if (decodedFlags.isEmpty()) {
            Text(
                text = "No open(2) flags recorded.",
                style = MaterialTheme.typography.bodySmall,
                color = FridaColors.TextMuted,
            )
        } else {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                decodedFlags.forEach { flag ->
                    BadgeChip(text = flag, color = FridaColors.Secondary)
                }
            }
        }
    }
}

@Composable
private fun CryptoOverviewContent(event: TraceEvent) {
    val args = event.args
    val rows = buildList {
        add("API" to event.api)
        args["transformation"]?.takeIf { it.isNotEmpty() }?.let { add("Transformation" to it) }
        args["algorithm"]?.takeIf { it.isNotEmpty() }?.let { add("Algorithm" to it) }
        args["opmode"]?.takeIf { it.isNotEmpty() }?.let { add("Mode" to it) }
        args["provider"]?.takeIf { it.isNotEmpty() }?.let { add("Provider" to it) }
        args["key_algorithm"]?.takeIf { it.isNotEmpty() }?.let { add("Key Algorithm" to it) }
        args["key_bits"]?.takeIf { it.isNotEmpty() }?.let { add("Key Size (bits)" to it) }
        args["ssl"]?.takeIf { it.isNotEmpty() }?.let { add("SSL Handle" to it) }
        args["len"]?.takeIf { it.isNotEmpty() }?.let { add("Buffer Bytes" to it) }
    }
    KeyValueSectionCard(title = "Cryptographic Operation", rows = rows, emptyText = "No crypto metadata.")
}

@Composable
private fun IpcOverviewContent(event: TraceEvent) {
    val args = event.args
    val rows = buildList {
        add("API" to event.api)
        args["action"]?.takeIf { it.isNotEmpty() }?.let { add("Action" to it) }
        args["interface"]?.takeIf { it.isNotEmpty() }?.let { add("Binder Interface" to it) }
        args["component"]?.takeIf { it.isNotEmpty() }?.let { add("Component" to it) }
        args["target_package"]?.takeIf { it.isNotEmpty() }?.let { add("Target Package" to it) }
        args["caller"]?.takeIf { it.isNotEmpty() }?.let { add("Caller" to it) }
        args["data"]?.takeIf { it.isNotEmpty() }?.let { add("Data URI" to it) }
        args["receiver_permission"]?.takeIf { it.isNotEmpty() }?.let { add("Receiver Permission" to it) }
        args["code"]?.takeIf { it.isNotEmpty() }?.let { add("Transaction Code" to it) }
        args["flags"]?.takeIf { it.isNotEmpty() }?.let { add("Flags" to it) }
    }
    KeyValueSectionCard(title = "IPC / Intent Summary", rows = rows, emptyText = "No IPC metadata.")
}

@Composable
private fun IpcExtrasTab(
    event: TraceEvent,
    onCopy: (String, String) -> Unit,
) {
    val extrasRaw = event.args["extras"]
    val extras = remember(extrasRaw) { parseIntentExtras(extrasRaw) }
    if (extras.isNotEmpty()) {
        KeyValueSectionCard(
            title = "Intent Extras (${extras.size})",
            rows = extras,
            emptyText = "No extras.",
        )
    } else if (!event.args["interface"].isNullOrBlank()) {
        KeyValueSectionCard(
            title = "Binder Parcel Metadata",
            rows = listOf(
                "Interface" to (event.args["interface"] ?: "-"),
                "Transaction Code" to (event.args["code"] ?: "-"),
                "Flags" to (event.args["flags"] ?: "-"),
            ),
            emptyText = "No Binder metadata.",
        )
    } else {
        SectionSurface(
            title = "Extras / Parcel",
            actionLabel = null,
            onAction = {},
        ) {
            Text(
                text = "No Intent extras or Parcel payload captured for this event.",
                style = MaterialTheme.typography.bodySmall,
                color = FridaColors.TextMuted,
            )
        }
    }
    if (!extrasRaw.isNullOrBlank()) {
        OutlinedButton(onClick = { onCopy("Intent extras", extrasRaw) }) {
            Text("Copy Extras")
        }
    }
}

@Composable
private fun LocationOverviewContent(
    event: TraceEvent,
    onCopy: (String, String) -> Unit,
) {
    val args = event.args
    val lat = args["latitude"]
    val lon = args["longitude"]
    val error = args["error"]

    if (!error.isNullOrBlank()) {
        Surface(
            color = FridaColors.DangerSurface,
            shape = RoundedCornerShape(8.dp),
            border = BorderStroke(1.dp, FridaColors.DangerBorder),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                text = "Error: $error",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = Color(0xFFFF8A80),
                modifier = Modifier.padding(10.dp),
            )
        }
    }

    if (!lat.isNullOrBlank() && !lon.isNullOrBlank()) {
        val coordText = "$lat, $lon"
        SectionSurface(
            title = "Coordinates",
            actionLabel = "Copy",
            onAction = { onCopy("coordinates", coordText) },
        ) {
            SelectionContainer {
                Text(
                    text = coordText,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.titleMedium,
                    color = FridaColors.Primary,
                    fontWeight = FontWeight.Bold,
                )
            }
        }
    }

    val rows = buildList {
        add("API" to event.api)
        args["provider"]?.takeIf { it.isNotEmpty() }?.let { add("Requested Provider" to it) }
        args["result_provider"]?.takeIf { it.isNotEmpty() }?.let { add("Result Provider" to it) }
        args["has_location"]?.takeIf { it.isNotEmpty() }?.let { add("Has Location" to it) }
        args["accuracy_m"]?.takeIf { it.isNotEmpty() }?.let { add("Accuracy" to "$it m") }
    }
    KeyValueSectionCard(title = "Location Summary", rows = rows, emptyText = "No location metadata.")
}

@Composable
private fun LifecycleOverviewContent(event: TraceEvent) {
    val fullActivity = event.args["activity"].orEmpty()
    val shortName = fullActivity.substringAfterLast('.', fullActivity)
    val callback = event.api.substringAfter('.', event.api)
    val rows = buildList {
        add("API" to event.api)
        add("Callback" to callback)
        if (shortName.isNotEmpty()) add("Activity" to shortName)
        if (fullActivity.isNotEmpty()) add("Full Class" to fullActivity)
        for ((k, v) in event.args) {
            if (k != "activity") add(k to v)
        }
    }
    KeyValueSectionCard(title = "Lifecycle Transition", rows = rows, emptyText = "No lifecycle metadata.")
}

@Composable
private fun CategoryParametersTab(
    event: TraceEvent,
    onCopy: (String, String) -> Unit,
) {
    val preview = event.args["preview"]
    val otherRows = event.args.entries
        .filter { it.key != "preview" }
        .map { it.key to it.value }

    KeyValueSectionCard(
        title = "Parameters",
        rows = otherRows,
        emptyText = "No additional parameters recorded.",
    )

    if (!preview.isNullOrBlank()) {
        SectionSurface(
            title = "Buffer Preview",
            actionLabel = "Copy",
            onAction = { onCopy("buffer preview", preview) },
        ) {
            SelectionContainer {
                Text(
                    text = preview,
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextPrimary,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(FridaColors.Background, RoundedCornerShape(8.dp))
                        .padding(10.dp),
                )
            }
        }
    }
}

@Composable
private fun RawEventJsonTab(
    event: TraceEvent,
    hydratedRequestBody: String?,
    hydratedResponseBody: String?,
    onCopy: (String, String) -> Unit,
) {
    val formatted = remember(event, hydratedRequestBody, hydratedResponseBody) {
        formatEventAsJson(
            event = event,
            hydratedRequestBody = hydratedRequestBody,
            hydratedResponseBody = hydratedResponseBody,
        )
    }

    SectionSurface(
        title = "Canonical Event JSON",
        actionLabel = "Copy",
        onAction = { onCopy("event JSON", formatted) },
    ) {
        SelectionContainer {
            Text(
                text = formatted,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = FridaColors.TextPrimary,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(FridaColors.Background, RoundedCornerShape(8.dp))
                    .padding(10.dp),
            )
        }
    }
}

@Composable
private fun SectionSurface(
    title: String,
    actionLabel: String?,
    onAction: () -> Unit,
    content: @Composable () -> Unit,
) {
    Surface(
        color = FridaColors.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = FridaColors.TextPrimary,
                )
                if (actionLabel != null) {
                    TextButton(
                        onClick = onAction,
                        contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                    ) {
                        Text(
                            text = actionLabel,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.Primary,
                        )
                    }
                }
            }
            content()
        }
    }
}

@Composable
private fun KeyValueSectionCard(
    title: String,
    rows: List<Pair<String, String>>,
    emptyText: String,
) {
    Surface(
        color = FridaColors.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold,
                color = FridaColors.TextPrimary,
            )
            if (rows.isEmpty()) {
                Text(
                    text = emptyText,
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )
            } else {
                SelectionContainer {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        rows.forEachIndexed { idx, (key, value) ->
                            Column(
                                modifier = Modifier.fillMaxWidth(),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = key,
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = FridaColors.Secondary,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(
                                    text = value.ifEmpty { "-" },
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = FridaColors.TextPrimary,
                                )
                            }
                            if (idx < rows.lastIndex) {
                                HorizontalDivider(color = FridaColors.SurfaceBorder.copy(alpha = 0.6f))
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BadgeChip(
    text: String,
    color: Color,
) {
    Surface(
        color = color.copy(alpha = 0.16f),
        shape = RoundedCornerShape(5.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.55f)),
    ) {
        Text(
            text = text,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
        )
    }
}

internal fun httpStatusColor(status: String): Color {
    val code = status.trim().toIntOrNull() ?: return FridaColors.TextMuted
    return when (code) {
        in 200..299 -> FridaColors.Primary
        in 300..399 -> FridaColors.Secondary
        in 400..499 -> FridaColors.Warning
        in 500..599 -> FridaColors.Danger
        else -> FridaColors.TextMuted
    }
}
