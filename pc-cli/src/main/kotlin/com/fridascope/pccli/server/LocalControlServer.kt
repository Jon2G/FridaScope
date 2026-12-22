package com.fridascope.pccli.server

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.codeshare.CodeShareCatalog
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareStore
import com.fridascope.engine.codeshare.CodeShareSummary
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.proxy.LocalHttpProxy
import com.fridascope.engine.ssl.LocalCaGenerator
import com.fridascope.engine.ssl.LocalCaStore
import com.fridascope.engine.text.TextBounds
import com.fridascope.pccli.adb.AdbClient
import com.fridascope.pccli.adb.AdbDevice
import com.fridascope.pccli.adb.AdbException
import com.fridascope.pccli.adb.AdbForwardHandle
import com.fridascope.pccli.adb.DeviceApp
import com.fridascope.pccli.adb.DeviceSslStatus
import com.fridascope.pccli.adb.FridaServerStatus
import com.fridascope.pccli.adb.PackageFilter
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URLDecoder
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

@Serializable
data class HealthResponse(
    val status: String,
    val mode: String,
    @SerialName("frida_version")
    val fridaVersion: String,
)

@Serializable
data class DevicesResponse(
    val devices: List<AdbDevice>,
)

@Serializable
data class AppsResponse(
    val apps: List<DeviceApp>,
)

@Serializable
data class ProfileDescriptor(
    val id: String,
    @SerialName("display_name")
    val displayName: String,
    val description: String,
)

@Serializable
data class ProfilesResponse(
    val profiles: List<ProfileDescriptor>,
)

@Serializable
data class StartTraceRequest(
    val device: String? = null,
    @SerialName("package")
    val packageName: String,
    val mode: String = "spawn",
    val profiles: List<String>? = null,
    @SerialName("avoid_root_detection")
    val avoidRootDetection: Boolean = false,
    @SerialName("capture_network_bodies")
    val captureNetworkBodies: Boolean = true,
    @SerialName("codeshare_scripts")
    val codeShareScripts: List<String>? = null,
)

@Serializable
data class StartTraceResponse(
    @SerialName("session_id")
    val sessionId: String,
    val pid: Int? = null,
    val status: String,
    @SerialName("avoid_root_detection")
    val avoidRootDetection: Boolean = false,
    @SerialName("codeshare_scripts")
    val codeShareScripts: List<String> = emptyList(),
)

@Serializable
data class DevicePortRequest(
    val device: String? = null,
    val port: Int = AdbClient.DEFAULT_FRIDA_PORT,
)

@Serializable
data class DeviceOnlyRequest(
    val device: String? = null,
)

@Serializable
data class PullSessionRequest(
    @SerialName("session_id")
    val sessionId: String,
    val device: String? = null,
)

@Serializable
data class DeleteSessionResponse(
    val deleted: Boolean,
    @SerialName("session_id")
    val sessionId: String,
)

@Serializable
data class CodeShareSummaryListResponse(
    val scripts: List<CodeShareSummary>,
)

@Serializable
data class CodeShareLibraryResponse(
    val scripts: List<CachedCodeShareScript>,
)

@Serializable
data class CodeShareFetchRequest(
    val slug: String,
    val enable: Boolean = true,
)

@Serializable
data class CodeShareToggleRequest(
    val slug: String,
    val enabled: Boolean,
)

@Serializable
data class SimpleActionResponse(
    val ok: Boolean,
    val message: String,
)

@Serializable
data class SslInstallSystemRequest(
    val device: String? = null,
    @SerialName("persist_ksu")
    val persistKsu: Boolean = true,
)

@Serializable
data class ProxyStartRequest(
    val device: String? = null,
    val port: Int = 8888,
    @SerialName("apply_global_proxy")
    val applyGlobalProxy: Boolean = true,
)

@Serializable
data class ProxyStatusResponse(
    val running: Boolean,
    val port: Int? = null,
    @SerialName("global_http_proxy")
    val globalHttpProxy: String? = null,
    @SerialName("captured_count")
    val capturedCount: Long = 0,
    val message: String = "",
)

@Serializable
data class StopTraceRequest(
    @SerialName("session_id")
    val sessionId: String? = null,
)

@Serializable
data class StopTraceResponse(
    @SerialName("session_id")
    val sessionId: String,
    @SerialName("package")
    val packageName: String,
    @SerialName("stopped_at")
    val stoppedAt: String? = null,
    val summary: SessionSummary,
    @SerialName("detection_count")
    val detectionCount: Int,
    @SerialName("dropped_events")
    val droppedEvents: Int,
    @SerialName("avoid_root_detection")
    val avoidRootDetection: Boolean = false,
)

@Serializable
data class LiveEventsResponse(
    @SerialName("session_id")
    val sessionId: String,
    val status: String,
    val cursor: Long,
    @SerialName("next_cursor")
    val nextCursor: Long,
    @SerialName("has_more")
    val hasMore: Boolean,
    val events: List<TraceEvent>,
    val detections: List<DetectionRecord>,
    @SerialName("dropped_events")
    val droppedEvents: Int,
)

@Serializable
data class SessionListItem(
    @SerialName("session_id")
    val sessionId: String,
    @SerialName("package")
    val packageName: String,
    @SerialName("started_at")
    val startedAt: String,
    @SerialName("stopped_at")
    val stoppedAt: String? = null,
    val mode: String,
    val profiles: List<String>,
    @SerialName("event_count")
    val eventCount: Int,
    @SerialName("detection_count")
    val detectionCount: Int,
    @SerialName("dropped_events")
    val droppedEvents: Int,
    @SerialName("avoid_root_detection")
    val avoidRootDetection: Boolean = false,
)

@Serializable
data class SessionsResponse(
    val sessions: List<SessionListItem>,
)

@Serializable
data class ErrorResponse(
    val error: String,
)

internal object HookProfileCatalog {
    fun describeAll(): List<ProfileDescriptor> = HookProfile.entries.map { profile ->
        ProfileDescriptor(
            id = profile.id,
            displayName = profile.displayName,
            description = when (profile) {
                HookProfile.NETWORK -> "HTTP(S), OkHttp, URLConnection, DNS, WebView, and TLS socket metadata"
                HookProfile.FILE -> "File streams, SQLite, and SharedPreferences access paths"
                HookProfile.CRYPTO -> "Cipher, MessageDigest, Mac, KeyStore, and SecretKeySpec metadata"
                HookProfile.IPC -> "Intents, ContentResolver, BroadcastReceiver, and Binder metadata"
                HookProfile.LOCATION -> "LocationManager and FusedLocationProvider access metadata"
                HookProfile.LIFECYCLE -> "Activity, Service, and Application lifecycle transitions"
            },
        )
    }
}

class LocalControlServer(
    private val engine: TraceEngine,
    private val adbClient: AdbClient? = null,
    val host: String = DEFAULT_HOST,
    val port: Int = DEFAULT_PORT,
    private val defaultDeviceSerial: String? = null,
    private val fridaPort: Int = AdbClient.DEFAULT_FRIDA_PORT,
    private val directLoopback: Boolean = false,
    private val mode: String = if (directLoopback) "standalone" else "pc",
    private val maxLogEntries: Int = MAX_LOG_ENTRIES,
    private val maxTrackedSessions: Int = MAX_TRACKED_SESSIONS,
    private val codeShareClient: CodeShareClient = CodeShareClient(),
    private val codeShareStore: CodeShareStore? = null,
    private val localCaStore: LocalCaStore? = null,
) : AutoCloseable {
    companion object {
        const val DEFAULT_HOST = "127.0.0.1"
        const val DEFAULT_PORT = 27045
        const val DEFAULT_EVENTS_LIMIT = 100
        const val MAX_EVENTS_LIMIT = 500
        const val MAX_LOG_ENTRIES = 20_000
        const val MAX_TRACKED_SESSIONS = 32
        private const val MAX_BODY_BYTES = 256 * 1024
        private val VALID_SESSION_ID_REGEX = Regex("""^[A-Za-z0-9_-]{1,64}$""")
        private val TRACES_EVENTS_REGEX = Regex("""^/traces/([^/]+)/events$""")
        private val TRACES_REPORT_REGEX = Regex("""^/traces/([^/]+)/report$""")
        private val SESSION_ITEM_REGEX = Regex("""^/sessions/([^/]+)$""")

        fun validateLoopbackHost(rawHost: String): InetAddress {
            val normalized = rawHost.trim().lowercase(Locale.US)
            if (normalized != "127.0.0.1" && normalized != "localhost") {
                throw IllegalArgumentException(
                    "LocalControlServer host must be loopback-only ('127.0.0.1' or 'localhost'), got '$rawHost'"
                )
            }
            return InetAddress.getByName("127.0.0.1")
        }
    }

    private val bindAddress: InetAddress = validateLoopbackHost(host)

    init {
        require(port in 0..65535) { "Invalid server port: $port (expected 0..65535)" }
        require(fridaPort in 1..65535) { "Invalid fridaPort: $fridaPort (expected 1..65535)" }
        require(maxLogEntries >= 1) { "Invalid maxLogEntries: $maxLogEntries (expected >= 1)" }
        require(maxTrackedSessions >= 1) { "Invalid maxTrackedSessions: $maxTrackedSessions (expected >= 1)" }
        if (!directLoopback) {
            requireNotNull(adbClient) { "AdbClient is required when directLoopback is false" }
        }
    }

    private val responseJson = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    private val strictRequestJson = Json {
        ignoreUnknownKeys = false
        isLenient = false
    }

    private data class EventIdentity(
        val category: String,
        val api: String,
        val args: Map<String, String>,
    )

    private data class SequencedEvent(
        val seq: Long,
        val event: TraceEvent,
    )

    private class SessionEventLog(
        val sessionId: String,
        private val maxEntries: Int,
    ) {
        private val lock = Any()
        private var nextSeq: Long = 0L
        private val entries = ArrayDeque<SequencedEvent>()
        private val observedCounts = LinkedHashMap<EventIdentity, Int>()
        private var lastStatus: TraceStatus = TraceStatus.CONNECTING
        private var lastDetections: List<DetectionRecord> = emptyList()
        private var lastDroppedEvents: Int = 0

        fun syncFromSnapshot(snapshot: EngineSnapshot) {
            if (snapshot.sessionId != sessionId) return
            synchronized(lock) {
                for (event in snapshot.events) {
                    val identity = EventIdentity(event.category, event.api, event.args)
                    val prevCount = observedCounts[identity] ?: 0
                    if (event.count > prevCount) {
                        nextSeq += 1L
                        appendBoundedLocked(SequencedEvent(seq = nextSeq, event = event))
                        observedCounts[identity] = event.count
                    }
                }
                lastStatus = snapshot.status
                lastDetections = snapshot.detections
                lastDroppedEvents = snapshot.droppedEvents
            }
        }

        fun seedFromCompleted(
            events: List<TraceEvent>,
            detections: List<DetectionRecord>,
            droppedEvents: Int,
        ) {
            synchronized(lock) {
                if (entries.isNotEmpty() || observedCounts.isNotEmpty()) return
                for (event in events) {
                    val identity = EventIdentity(event.category, event.api, event.args)
                    nextSeq += 1L
                    appendBoundedLocked(SequencedEvent(seq = nextSeq, event = event))
                    observedCounts[identity] = event.count
                }
                lastStatus = TraceStatus.STOPPED
                lastDetections = detections
                lastDroppedEvents = droppedEvents
            }
        }

        fun poll(
            cursor: Long,
            limit: Int,
            category: String? = null,
            search: String? = null,
        ): LiveEventsResponse = synchronized(lock) {
            val catFilter = category?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() }
            val queryFilter = search?.trim()?.lowercase(Locale.US)?.takeIf { it.isNotEmpty() }
            val matching = entries.filter { entry ->
                if (entry.seq <= cursor) return@filter false
                val ev = entry.event
                if (catFilter != null && !ev.category.equals(catFilter, ignoreCase = true)) {
                    return@filter false
                }
                if (queryFilter != null) {
                    val inMeta = ev.category.lowercase(Locale.US).contains(queryFilter) ||
                        ev.api.lowercase(Locale.US).contains(queryFilter)
                    val inArgs = ev.args.entries.any { (k, v) ->
                        k.lowercase(Locale.US).contains(queryFilter) ||
                            v.lowercase(Locale.US).contains(queryFilter)
                    }
                    if (!inMeta && !inArgs) return@filter false
                }
                true
            }
            val page = matching.take(limit)
            val hasMore = matching.size > limit
            val nextCursor = page.lastOrNull()?.seq ?: cursor
            LiveEventsResponse(
                sessionId = sessionId,
                status = lastStatus.name,
                cursor = cursor,
                nextCursor = nextCursor,
                hasMore = hasMore,
                events = page.map { it.event },
                detections = lastDetections,
                droppedEvents = lastDroppedEvents,
            )
        }

        private fun appendBoundedLocked(entry: SequencedEvent) {
            while (entries.size >= maxEntries) {
                entries.removeFirst()
            }
            entries.addLast(entry)
        }
    }

    private val traceLock = Any()
    private val sessionLogsLock = Any()
    private val sessionLogs = LinkedHashMap<String, SessionEventLog>()
    private val started = AtomicBoolean(false)

    @Volatile
    private var activeSessionId: String? = null

    @Volatile
    private var activeForward: AdbForwardHandle? = null

    @Volatile
    private var activeReverse: AdbForwardHandle? = null

    @Volatile
    private var activeProxy: LocalHttpProxy? = null

    @Volatile
    private var activeProxyDevice: String? = null

    @Volatile
    private var activeProxyAppliedGlobal: Boolean = false

    @Volatile
    private var httpServer: HttpServer? = null

    @Volatile
    private var httpExecutor: ExecutorService? = null

    @Volatile
    private var observerScope: CoroutineScope? = null

    @Volatile
    private var observerJob: Job? = null

    val boundPort: Int
        get() = httpServer?.address?.port ?: port

    val baseUrl: String
        get() = "http://127.0.0.1:$boundPort"

    fun start() {
        if (!started.compareAndSet(false, true)) return
        val server = HttpServer.create(InetSocketAddress(bindAddress, port), 0)
        val executor = Executors.newFixedThreadPool(4) { runnable ->
            Thread(runnable, "fridascope-control-http").apply { isDaemon = true }
        }
        server.executor = executor
        server.createContext("/") { exchange -> handleExchange(exchange) }

        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        val job = scope.launch {
            engine.state.collect { snapshot ->
                val sid = snapshot.sessionId ?: return@collect
                val log = getOrCreateSessionLog(sid)
                log.syncFromSnapshot(snapshot)
                if (snapshot.status == TraceStatus.STOPPED || snapshot.status == TraceStatus.ERROR) {
                    synchronized(traceLock) {
                        if (activeSessionId == sid) {
                            runCatching { activeForward?.close() }
                            activeForward = null
                            activeSessionId = null
                        }
                    }
                }
            }
        }

        httpServer = server
        httpExecutor = executor
        observerScope = scope
        observerJob = job
        server.start()
    }

    fun stop(delaySeconds: Int = 0) {
        if (!started.compareAndSet(true, false)) return

        runCatching { httpServer?.stop(delaySeconds) }
        httpServer = null

        runCatching {
            val currentSnap = engine.state.value
            if (currentSnap.status == TraceStatus.RUNNING || currentSnap.status == TraceStatus.CONNECTING) {
                engine.stopTrace()
                currentSnap.sessionId?.let { sid ->
                    getSessionLog(sid)?.syncFromSnapshot(engine.state.value)
                }
            }
        }

        synchronized(traceLock) {
            runCatching { activeForward?.close() }
            activeForward = null
            activeSessionId = null
            runCatching { activeProxy?.stop() }
            activeProxy = null
            runCatching { activeReverse?.close() }
            activeReverse = null
            if (activeProxyAppliedGlobal && activeProxyDevice != null) {
                runCatching { adbClient?.clearGlobalProxy(activeProxyDevice!!) }
            }
            activeProxyAppliedGlobal = false
            activeProxyDevice = null
        }

        runCatching { observerJob?.cancel() }
        observerJob = null
        runCatching { observerScope?.cancel() }
        observerScope = null

        httpExecutor?.let { exec ->
            runCatching {
                exec.shutdownNow()
                exec.awaitTermination(1, TimeUnit.SECONDS)
            }
        }
        httpExecutor = null
    }

    override fun close() {
        stop(0)
    }

    private fun handleExchange(exchange: HttpExchange) {
        try {
            val method = exchange.requestMethod.uppercase(Locale.US)
            val path = exchange.requestURI.rawPath ?: "/"
            val query = parseQueryParams(exchange.requestURI.rawQuery)

            when {
                path == "/health" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    handleHealth(exchange)
                }
                path == "/devices" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    handleDevices(exchange)
                }
                path == "/apps" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    handleApps(exchange, query)
                }
                path == "/profiles" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    handleProfiles(exchange)
                }
                path == "/traces/start" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleStartTrace(exchange)
                }
                path == "/traces/stop" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleStopTrace(exchange)
                }
                path == "/sessions" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    handleSessions(exchange)
                }
                path == "/sessions/pull" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handlePullSession(exchange)
                }
                path == "/frida-server/status" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    handleFridaServerStatus(exchange, query)
                }
                path == "/frida-server/start" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleFridaServerStart(exchange)
                }
                path == "/frida-server/stop" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleFridaServerStop(exchange)
                }
                path == "/codeshare/recommended" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    sendJson(exchange, 200, responseJson.encodeToString(CodeShareSummaryListResponse(CodeShareCatalog.RECOMMENDED)))
                }
                path == "/codeshare/search" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    val q = query["q"] ?: query["query"] ?: ""
                    val list = codeShareClient.search(q).getOrThrow()
                    sendJson(exchange, 200, responseJson.encodeToString(CodeShareSummaryListResponse(list)))
                }
                path == "/codeshare/library" -> {
                    when (method) {
                        "GET" -> {
                            val list = codeShareStore?.listScripts() ?: emptyList()
                            sendJson(exchange, 200, responseJson.encodeToString(CodeShareLibraryResponse(list)))
                        }
                        "DELETE" -> {
                            val slug = query["slug"]?.trim().orEmpty()
                            require(slug.isNotEmpty()) { "Missing required query parameter 'slug'" }
                            val list = codeShareStore?.deleteScript(slug) ?: emptyList()
                            sendJson(exchange, 200, responseJson.encodeToString(CodeShareLibraryResponse(list)))
                        }
                        else -> sendMethodNotAllowed(exchange, "GET, DELETE")
                    }
                }
                path == "/codeshare/fetch" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleCodeShareFetch(exchange)
                }
                path == "/codeshare/toggle" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleCodeShareToggle(exchange)
                }
                path == "/ssl/status" -> {
                    if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                    handleSslStatus(exchange, query)
                }
                path == "/ssl/install-system" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleSslInstallSystem(exchange)
                }
                path == "/ssl/stage-der" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleSslStageDer(exchange)
                }
                path == "/ssl/proxy/clear" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleClearGlobalProxy(exchange)
                }
                path == "/ssl/restore" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleRestoreDeviceSsl(exchange)
                }
                path == "/proxy/start" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleProxyStart(exchange)
                }
                path == "/proxy/stop" -> {
                    if (method != "POST") return sendMethodNotAllowed(exchange, "POST")
                    handleProxyStop(exchange)
                }
                else -> {
                    val eventsMatch = TRACES_EVENTS_REGEX.matchEntire(path)
                    if (eventsMatch != null) {
                        if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                        handleGetEvents(exchange, urlDecode(eventsMatch.groupValues[1]), query)
                        return
                    }
                    val reportMatch = TRACES_REPORT_REGEX.matchEntire(path)
                    if (reportMatch != null) {
                        if (method != "GET") return sendMethodNotAllowed(exchange, "GET")
                        handleGetReport(exchange, urlDecode(reportMatch.groupValues[1]), query)
                        return
                    }
                    val sessionMatch = SESSION_ITEM_REGEX.matchEntire(path)
                    if (sessionMatch != null) {
                        if (method != "DELETE") return sendMethodNotAllowed(exchange, "DELETE")
                        handleDeleteSession(exchange, urlDecode(sessionMatch.groupValues[1]))
                        return
                    }
                    sendError(exchange, 404, "Unknown endpoint: $method $path")
                }
            }
        } catch (err: IllegalArgumentException) {
            sendError(exchange, 400, err.message ?: "Bad request")
        } catch (err: AdbException) {
            sendError(exchange, 502, err.message ?: "ADB error")
        } catch (err: Throwable) {
            sendError(exchange, 500, err.message ?: err.javaClass.simpleName)
        } finally {
            runCatching { exchange.close() }
        }
    }

    private fun handleHealth(exchange: HttpExchange) {
        val version = engine.fridaVersion().getOrElse { "unavailable" }
        val payload = HealthResponse(
            status = "ok",
            mode = mode,
            fridaVersion = TextBounds.truncate(version, maxLength = 64),
        )
        sendJson(exchange, 200, responseJson.encodeToString(payload))
    }

    private fun handleDevices(exchange: HttpExchange) {
        val devices = if (directLoopback) {
            listOf(
                AdbDevice(
                    serial = "local",
                    state = "device",
                    model = "local-loopback",
                    device = "127.0.0.1",
                )
            )
        } else {
            requireNotNull(adbClient).listDevices()
        }
        sendJson(exchange, 200, responseJson.encodeToString(DevicesResponse(devices)))
    }

    private fun handleApps(exchange: HttpExchange, query: Map<String, String>) {
        val filter = PackageFilter.parse(query["filter"])
        val runningOnly = parseBooleanParam(query["running"], defaultValue = false)

        val apps = if (directLoopback) {
            val procs = engine.listRunningProcesses("127.0.0.1:$fridaPort").getOrDefault(emptyList())
            procs.map { proc ->
                DeviceApp(
                    packageName = proc.identifier ?: proc.name,
                    system = false,
                    running = true,
                    pid = proc.pid,
                )
            }
        } else {
            val adb = requireNotNull(adbClient)
            val device = adb.resolveDevice(query["device"] ?: defaultDeviceSerial)
            val processes = fetchRunningProcessesSafely(adb, device.serial)
            adb.listInstalledApps(
                serial = device.serial,
                filter = filter,
                runningProcesses = processes,
            )
        }

        val filtered = if (runningOnly) apps.filter { it.running } else apps
        sendJson(exchange, 200, responseJson.encodeToString(AppsResponse(filtered)))
    }

    private fun fetchRunningProcessesSafely(
        adb: AdbClient,
        serial: String,
    ) = synchronized(traceLock) {
        val existing = activeForward
        if (existing != null && !existing.isClosed && existing.serial == serial && existing.localPort == fridaPort) {
            engine.listRunningProcesses(existing.loopbackAddress).getOrDefault(emptyList())
        } else {
            runCatching {
                adb.forwardFridaPort(serial, fridaPort, AdbClient.DEFAULT_FRIDA_PORT).use { handle ->
                    engine.listRunningProcesses(handle.loopbackAddress).getOrDefault(emptyList())
                }
            }.getOrDefault(emptyList())
        }
    }

    private fun handleProfiles(exchange: HttpExchange) {
        sendJson(exchange, 200, responseJson.encodeToString(ProfilesResponse(HookProfileCatalog.describeAll())))
    }

    private fun handleStartTrace(exchange: HttpExchange) {
        val body = readRequestBody(exchange)
        val req = try {
            strictRequestJson.decodeFromString<StartTraceRequest>(body)
        } catch (err: Exception) {
            throw IllegalArgumentException("Invalid JSON request body: ${err.message}")
        }

        val pkg = req.packageName.trim()
        require(pkg.isNotEmpty()) { "Field 'package' must not be blank" }

        val attachMode = when (req.mode.trim().lowercase(Locale.US)) {
            "spawn" -> AttachMode.SPAWN
            "attach" -> AttachMode.ATTACH
            else -> throw IllegalArgumentException("Invalid mode '${req.mode}': expected 'spawn' or 'attach'")
        }

        val profiles = parseRequestedProfiles(req.profiles)

        val response = synchronized(traceLock) {
            val priorSnapshot = engine.state.value
            if (priorSnapshot.status == TraceStatus.CONNECTING || priorSnapshot.status == TraceStatus.RUNNING) {
                engine.stopTrace()
                priorSnapshot.sessionId?.let { priorSid ->
                    getOrCreateSessionLog(priorSid).syncFromSnapshot(engine.state.value)
                }
            }
            runCatching { activeForward?.close() }
            activeForward = null
            activeSessionId = null

            val address = if (directLoopback) {
                "127.0.0.1:$fridaPort"
            } else {
                val adb = requireNotNull(adbClient)
                val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
                val status = runCatching { adb.checkFridaServerReady(device.serial) }.getOrNull()
                if (status != null && status.running && !status.loopbackOnly) {
                    throw AdbException(status.details)
                }
                val forward = adb.forwardFridaPort(device.serial, fridaPort, AdbClient.DEFAULT_FRIDA_PORT)
                activeForward = forward
                forward.loopbackAddress
            }

            val resolvedCodeShare = resolveRequestedCodeShareScripts(req.codeShareScripts)

            val startResult = engine.startTrace(
                packageName = pkg,
                attachMode = attachMode,
                profiles = profiles,
                address = address,
                avoidRootDetection = req.avoidRootDetection,
                captureNetworkBodies = req.captureNetworkBodies,
                codeShareScripts = resolvedCodeShare,
            )

            if (startResult.isFailure) {
                runCatching { activeForward?.close() }
                activeForward = null
                activeSessionId = null
                val cause = startResult.exceptionOrNull()
                throw IllegalStateException(
                    TextBounds.truncate(cause?.message ?: "Failed to start trace", 256),
                    cause,
                )
            }

            val sessionId = startResult.getOrThrow()
            activeSessionId = sessionId
            val snapshot = engine.state.value
            val log = getOrCreateSessionLog(sessionId)
            log.syncFromSnapshot(snapshot)

            StartTraceResponse(
                sessionId = sessionId,
                pid = snapshot.pid,
                status = snapshot.status.name,
                avoidRootDetection = snapshot.avoidRootDetection,
                codeShareScripts = snapshot.codeShareScripts,
            )
        }

        sendJson(exchange, 200, responseJson.encodeToString(response))
    }

    private fun handleStopTrace(exchange: HttpExchange) {
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) {
            StopTraceRequest()
        } else {
            try {
                strictRequestJson.decodeFromString<StopTraceRequest>(body)
            } catch (err: Exception) {
                throw IllegalArgumentException("Invalid JSON request body: ${err.message}")
            }
        }

        val requestedId = req.sessionId?.trim()?.takeIf { it.isNotEmpty() }
        if (requestedId != null) {
            validateSessionId(requestedId)
        }

        val response = synchronized(traceLock) {
            val activeId = engine.state.value.sessionId
            if (activeId == null) {
                sendError(exchange, 404, "No active trace session")
                return
            }
            if (requestedId != null && requestedId != activeId) {
                sendError(exchange, 404, "Session '$requestedId' is not the active trace session")
                return
            }

            val traceSerial = activeForward?.serial ?: defaultDeviceSerial
            val report = engine.stopTrace()
            val afterSnapshot = engine.state.value
            getOrCreateSessionLog(activeId).syncFromSnapshot(afterSnapshot)

            runCatching { activeForward?.close() }
            activeForward = null
            activeSessionId = null

            if (report == null) {
                sendError(exchange, 404, "No trace session report available")
                return
            }

            if (!directLoopback && traceSerial != null) {
                runCatching { adbClient?.pushSessionToApp(traceSerial, report) }
            }

            StopTraceResponse(
                sessionId = report.sessionId,
                packageName = report.packageName,
                stoppedAt = report.stoppedAt,
                summary = report.summary,
                detectionCount = report.detections.size,
                droppedEvents = report.droppedEvents,
                avoidRootDetection = report.avoidRootDetection,
            )
        }

        sendJson(exchange, 200, responseJson.encodeToString(response))
    }

    private fun handleGetEvents(
        exchange: HttpExchange,
        sessionId: String,
        query: Map<String, String>,
    ) {
        validateSessionId(sessionId)

        val cursor = query["cursor"]?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            raw.toLongOrNull()?.takeIf { it >= 0L }
                ?: throw IllegalArgumentException("Invalid cursor '$raw': expected non-negative integer")
        } ?: 0L

        val requestedLimit = query["limit"]?.trim()?.takeIf { it.isNotEmpty() }?.let { raw ->
            raw.toIntOrNull()?.takeIf { it >= 1 }
                ?: throw IllegalArgumentException("Invalid limit '$raw': expected positive integer")
        } ?: DEFAULT_EVENTS_LIMIT
        val limit = requestedLimit.coerceIn(1, MAX_EVENTS_LIMIT)

        val snapshot = engine.state.value
        val log = if (snapshot.sessionId == sessionId) {
            val activeLog = getOrCreateSessionLog(sessionId)
            activeLog.syncFromSnapshot(snapshot)
            activeLog
        } else {
            val existing = getSessionLog(sessionId)
            if (existing != null) {
                existing
            } else {
                val saved = engine.loadSavedSession(sessionId)
                    ?: return sendError(exchange, 404, "Session '$sessionId' not found")
                val seeded = getOrCreateSessionLog(sessionId)
                seeded.seedFromCompleted(saved.events, saved.detections, saved.droppedEvents)
                seeded
            }
        }

        val payload = log.poll(
            cursor = cursor,
            limit = limit,
            category = query["category"],
            search = query["search"],
        )
        sendJson(exchange, 200, responseJson.encodeToString(payload))
    }

    private fun handleGetReport(
        exchange: HttpExchange,
        sessionId: String,
        query: Map<String, String> = emptyMap(),
    ) {
        validateSessionId(sessionId)
        val includeFullBodies = parseBooleanParam(query["full_bodies"], defaultValue = false)

        val reportJson = if (engine.state.value.sessionId == sessionId) {
            engine.exportReportJson(includeFullBodies = includeFullBodies)
        } else {
            engine.exportSessionJson(sessionId, includeFullBodies = includeFullBodies)
        }

        if (reportJson == null) {
            sendError(exchange, 404, "Report for session '$sessionId' not found")
            return
        }
        sendJson(exchange, 200, reportJson)
    }

    private fun handleDeleteSession(exchange: HttpExchange, sessionId: String) {
        validateSessionId(sessionId)
        val deleted = engine.deleteSavedSession(sessionId)
        if (!deleted) {
            sendError(exchange, 404, "Session '$sessionId' not found")
            return
        }
        synchronized(sessionLogsLock) {
            sessionLogs.remove(sessionId)
        }
        sendJson(exchange, 200, responseJson.encodeToString(DeleteSessionResponse(deleted = true, sessionId = sessionId)))
    }

    private fun handlePullSession(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val req = strictRequestJson.decodeFromString<PullSessionRequest>(readRequestBody(exchange))
        validateSessionId(req.sessionId.trim())
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        val tempFile = java.nio.file.Files.createTempFile("fridascope-pull-", ".json").toFile()
        try {
            adb.pullStandaloneSession(device.serial, req.sessionId.trim(), tempFile)
            sendJson(exchange, 200, tempFile.readText(Charsets.UTF_8))
        } finally {
            runCatching { tempFile.delete() }
        }
    }

    private fun handleFridaServerStatus(exchange: HttpExchange, query: Map<String, String>) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val device = adb.resolveDevice(query["device"] ?: defaultDeviceSerial)
        val targetPort = query["port"]?.trim()?.toIntOrNull() ?: AdbClient.DEFAULT_FRIDA_PORT
        AdbClient.validatePort(targetPort, "port")
        val status: FridaServerStatus = adb.checkFridaServerReady(device.serial, targetPort)
        sendJson(exchange, 200, responseJson.encodeToString(status))
    }

    private fun handleFridaServerStart(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) DevicePortRequest() else strictRequestJson.decodeFromString<DevicePortRequest>(body)
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        AdbClient.validatePort(req.port, "port")
        val status = adb.startFridaServerLoopback(device.serial, req.port)
        sendJson(exchange, 200, responseJson.encodeToString(status))
    }

    private fun handleFridaServerStop(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) DevicePortRequest() else strictRequestJson.decodeFromString<DevicePortRequest>(body)
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        AdbClient.validatePort(req.port, "port")
        val status = adb.stopFridaServer(device.serial, req.port)
        sendJson(exchange, 200, responseJson.encodeToString(status))
    }

    private fun handleCodeShareFetch(exchange: HttpExchange) {
        val req = strictRequestJson.decodeFromString<CodeShareFetchRequest>(readRequestBody(exchange))
        val fetched = codeShareClient.fetchProject(req.slug).getOrThrow()
        val saved = fetched.copy(enabled = req.enable)
        codeShareStore?.saveScript(saved)
        sendJson(exchange, 200, responseJson.encodeToString(saved))
    }

    private fun handleCodeShareToggle(exchange: HttpExchange) {
        val req = strictRequestJson.decodeFromString<CodeShareToggleRequest>(readRequestBody(exchange))
        val list = codeShareStore?.setEnabled(req.slug, req.enabled)
            ?: throw IllegalStateException("CodeShare store is not configured")
        sendJson(exchange, 200, responseJson.encodeToString(CodeShareLibraryResponse(list)))
    }

    private fun handleSslStatus(exchange: HttpExchange, query: Map<String, String>) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val device = adb.resolveDevice(query["device"] ?: defaultDeviceSerial)
        val status: DeviceSslStatus = adb.checkSslEnvironment(device.serial)
        sendJson(exchange, 200, responseJson.encodeToString(status))
    }

    private fun handleClearGlobalProxy(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) DeviceOnlyRequest() else strictRequestJson.decodeFromString<DeviceOnlyRequest>(body)
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        val msg = adb.clearGlobalProxy(device.serial)
        sendJson(exchange, 200, responseJson.encodeToString(SimpleActionResponse(ok = true, message = msg)))
    }

    private fun handleSslInstallSystem(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val caStore = requireNotNull(localCaStore) { "LocalCaStore is not configured" }
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) SslInstallSystemRequest() else strictRequestJson.decodeFromString<SslInstallSystemRequest>(body)
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        val ca = caStore.createIfMissing()
        val info = LocalCaGenerator.inspectCertificate(ca.certificate, ca.certificateDer, ca.certificatePem)
        val status = adb.installSystemCa(
            serial = device.serial,
            sourcePemFile = caStore.certPemFile,
            certFileName = info.androidCertFileName,
            persistKernelSuModule = req.persistKsu,
        )
        sendJson(exchange, 200, responseJson.encodeToString(status))
    }

    private fun handleSslStageDer(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val caStore = requireNotNull(localCaStore) { "LocalCaStore is not configured" }
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) DeviceOnlyRequest() else strictRequestJson.decodeFromString<DeviceOnlyRequest>(body)
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        val ca = caStore.createIfMissing()
        val status = adb.stageDerCertificate(
            serial = device.serial,
            sourceDerFile = caStore.certDerFile,
            expectedDerSha256Hex = ca.derSha256Hex,
        )
        sendJson(exchange, 200, responseJson.encodeToString(status))
    }

    private fun handleProxyStart(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val caStore = requireNotNull(localCaStore) { "LocalCaStore is not configured" }
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) ProxyStartRequest() else strictRequestJson.decodeFromString<ProxyStartRequest>(body)
        AdbClient.validatePort(req.port, "port")
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        caStore.createIfMissing()

        val resp = synchronized(traceLock) {
            runCatching { activeProxy?.stop() }
            runCatching { activeReverse?.close() }
            val proxy = LocalHttpProxy(
                caProvider = { caStore.load() },
                onExchange = { exchangeObj -> engine.ingestProxyExchange(exchangeObj) },
                captureBodiesProvider = { true },
            )
            val boundPort = proxy.start(port = req.port).getOrThrow()
            val reverse = adb.reversePort(device.serial, remotePort = boundPort, localPort = boundPort)
            val appliedGlobal = if (req.applyGlobalProxy) {
                adb.applyGlobalProxy(device.serial, boundPort)
            } else {
                null
            }
            activeProxy = proxy
            activeReverse = reverse
            activeProxyDevice = device.serial
            activeProxyAppliedGlobal = req.applyGlobalProxy
            ProxyStatusResponse(
                running = true,
                port = boundPort,
                globalHttpProxy = appliedGlobal,
                capturedCount = proxy.state.value.capturedCount,
                message = "Proxy listening on 127.0.0.1:$boundPort with adb reverse",
            )
        }
        sendJson(exchange, 200, responseJson.encodeToString(resp))
    }

    private fun handleProxyStop(exchange: HttpExchange) {
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) DeviceOnlyRequest() else strictRequestJson.decodeFromString<DeviceOnlyRequest>(body)
        val resp = synchronized(traceLock) {
            val captured = activeProxy?.state?.value?.capturedCount ?: 0L
            runCatching { activeProxy?.stop() }
            activeProxy = null
            runCatching { activeReverse?.close() }
            activeReverse = null
            val targetSerial = req.device ?: activeProxyDevice ?: defaultDeviceSerial
            if (activeProxyAppliedGlobal && targetSerial != null) {
                runCatching { adbClient?.clearGlobalProxy(targetSerial) }
            }
            activeProxyAppliedGlobal = false
            activeProxyDevice = null
            ProxyStatusResponse(
                running = false,
                port = null,
                globalHttpProxy = null,
                capturedCount = captured,
                message = "Local proxy stopped",
            )
        }
        sendJson(exchange, 200, responseJson.encodeToString(resp))
    }

    private fun handleRestoreDeviceSsl(exchange: HttpExchange) {
        val adb = requireNotNull(adbClient) { "ADB client unavailable in direct-loopback mode" }
        val body = readRequestBody(exchange).trim()
        val req = if (body.isEmpty()) DeviceOnlyRequest() else strictRequestJson.decodeFromString<DeviceOnlyRequest>(body)
        val device = adb.resolveDevice(req.device ?: defaultDeviceSerial)
        val status = adb.restoreDeviceSslAndProxy(device.serial)
        sendJson(exchange, 200, responseJson.encodeToString(status))
    }

    private fun resolveRequestedCodeShareScripts(requested: List<String>?): List<CachedCodeShareScript> {
        if (requested == null) {
            return codeShareStore?.getEnabledScripts() ?: emptyList()
        }
        val out = ArrayList<CachedCodeShareScript>()
        for (rawSlug in requested) {
            val trimmed = rawSlug.trim()
            if (trimmed.isEmpty()) continue
            val pair = CodeShareClient.parseSlug(trimmed)
                ?: throw IllegalArgumentException("Invalid CodeShare slug '$trimmed'")
            val fullSlug = "${pair.first}/${pair.second}"
            val cached = codeShareStore?.getScript(fullSlug)
            val script = cached ?: codeShareClient.fetchProject(pair.first, pair.second).getOrThrow().also {
                codeShareStore?.saveScript(it)
            }
            out.add(script)
        }
        return out
    }

    private fun handleSessions(exchange: HttpExchange) {
        val items = engine.listSavedSessions().map { meta ->
            SessionListItem(
                sessionId = meta.sessionId,
                packageName = meta.packageName,
                startedAt = meta.startedAt,
                stoppedAt = meta.stoppedAt,
                mode = meta.mode,
                profiles = meta.profiles,
                eventCount = meta.eventCount,
                detectionCount = meta.detectionCount,
                droppedEvents = meta.droppedEvents,
                avoidRootDetection = meta.avoidRootDetection,
            )
        }
        sendJson(exchange, 200, responseJson.encodeToString(SessionsResponse(items)))
    }

    private fun parseRequestedProfiles(requested: List<String>?): Set<HookProfile> {
        if (requested == null || requested.isEmpty()) {
            return HookProfile.ALL
        }
        val result = LinkedHashSet<HookProfile>()
        for (raw in requested) {
            val token = raw.trim().lowercase(Locale.US)
            if (token.isEmpty()) continue
            when (token) {
                "all" -> return HookProfile.ALL
                "basic" -> result.addAll(HookProfile.BASIC)
                else -> {
                    val parsed = HookProfile.fromId(token)
                        ?: throw IllegalArgumentException(
                            "Unknown hook profile '$raw'. Valid profiles: ${HookProfile.entries.joinToString(", ") { it.id }}"
                        )
                    result.add(parsed)
                }
            }
        }
        return result.ifEmpty { HookProfile.ALL }
    }

    private fun getSessionLog(sessionId: String): SessionEventLog? = synchronized(sessionLogsLock) {
        sessionLogs[sessionId]
    }

    private fun getOrCreateSessionLog(sessionId: String): SessionEventLog = synchronized(sessionLogsLock) {
        sessionLogs[sessionId]?.let { return it }
        while (sessionLogs.size >= maxTrackedSessions) {
            val evictKey = sessionLogs.keys.firstOrNull { it != activeSessionId }
                ?: sessionLogs.keys.firstOrNull()
                ?: break
            sessionLogs.remove(evictKey)
        }
        SessionEventLog(sessionId, maxLogEntries).also { sessionLogs[sessionId] = it }
    }

    private fun validateSessionId(sessionId: String) {
        require(VALID_SESSION_ID_REGEX.matches(sessionId)) {
            "Invalid session_id '$sessionId': must match ^[A-Za-z0-9_-]{1,64}$"
        }
    }

    private fun readRequestBody(exchange: HttpExchange): String {
        val bytes = exchange.requestBody.use { stream ->
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(4096)
            var total = 0
            while (true) {
                val read = stream.read(buf)
                if (read < 0) break
                total += read
                if (total > MAX_BODY_BYTES) {
                    throw IllegalArgumentException("Request body exceeds maximum size ($MAX_BODY_BYTES bytes)")
                }
                out.write(buf, 0, read)
            }
            out.toByteArray()
        }
        return String(bytes, Charsets.UTF_8)
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = LinkedHashMap<String, String>()
        for (pair in rawQuery.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            if (idx < 0) {
                map[urlDecode(pair)] = ""
            } else {
                map[urlDecode(pair.substring(0, idx))] = urlDecode(pair.substring(idx + 1))
            }
        }
        return map
    }

    private fun parseBooleanParam(raw: String?, defaultValue: Boolean): Boolean {
        val normalized = raw?.trim()?.lowercase(Locale.US) ?: return defaultValue
        return when (normalized) {
            "" -> defaultValue
            "true", "1", "yes" -> true
            "false", "0", "no" -> false
            else -> throw IllegalArgumentException("Invalid boolean parameter '$raw': expected true or false")
        }
    }

    private fun urlDecode(value: String): String = URLDecoder.decode(value, Charsets.UTF_8)

    private fun sendMethodNotAllowed(exchange: HttpExchange, allowed: String) {
        exchange.responseHeaders.set("Allow", allowed)
        sendError(exchange, 405, "Method not allowed; expected $allowed")
    }

    private fun sendError(exchange: HttpExchange, statusCode: Int, message: String) {
        val safeMsg = TextBounds.truncate(message, maxLength = 256)
        sendJson(exchange, statusCode, responseJson.encodeToString(ErrorResponse(safeMsg)))
    }

    private fun sendJson(exchange: HttpExchange, statusCode: Int, body: String) {
        val bytes = body.toByteArray(Charsets.UTF_8)
        exchange.responseHeaders.set("Content-Type", "application/json; charset=utf-8")
        exchange.responseHeaders.set("Cache-Control", "no-store")
        try {
            exchange.sendResponseHeaders(statusCode, bytes.size.toLong())
            exchange.responseBody.use { it.write(bytes) }
        } catch (_: IOException) {
            // Client closed connection before reading response.
        }
    }
}
