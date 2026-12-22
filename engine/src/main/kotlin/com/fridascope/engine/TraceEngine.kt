package com.fridascope.engine

import com.fridascope.engine.aggregation.EventAggregator
import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.detection.DetectionObserver
import com.fridascope.engine.hooks.HookAssetLoader
import com.fridascope.engine.jni.FridaNativeBridge
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.model.SessionMetadata
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.SessionStorageStats
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.persistence.PayloadLimits
import com.fridascope.engine.persistence.PayloadStore
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.persistence.StoredPayload
import com.fridascope.engine.text.EngineLogger
import com.fridascope.engine.text.TextBounds
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import com.fridascope.engine.transport.JniFridaTransport
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import kotlin.math.roundToLong

class TraceEngine(
    private val transport: FridaTransport = JniFridaTransport(),
    private val logger: EngineLogger = EngineLogger(),
    private val mode: String = "standalone",
    private val scriptLoader: ((Set<HookProfile>) -> String)? = null,
    private val clockNanos: () -> Long = System::nanoTime,
    private val nowIsoProvider: () -> String = {
        DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(Instant.now().atOffset(ZoneOffset.UTC))
    },
    maxUniqueRows: Int = EventAggregator.DEFAULT_MAX_UNIQUE_ROWS,
    private val sessionStore: SessionStore? = null,
    private val payloadStore: PayloadStore? = null,
    private val checkpointIntervalMs: Long = DEFAULT_CHECKPOINT_INTERVAL_MS,
    private val scriptLoaderWithOptions: ((Set<HookProfile>, Boolean) -> String)? = null,
    private val scriptLoaderWithFullOptions: (Set<HookProfile>, Boolean, Boolean) -> String = { profiles, avoidRootDetection, captureNetworkBodies ->
        HookAssetLoader.loadProfilesScript(
            profiles = profiles,
            avoidRootDetection = avoidRootDetection,
            captureNetworkBodies = captureNetworkBodies,
        )
    },
) {
    companion object {
        const val DEFAULT_FRIDA_ADDRESS = "127.0.0.1:27042"
        const val DEFAULT_CHECKPOINT_INTERVAL_MS = 5_000L
        private const val TAG = "FridaScopeEngine"
    }

    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    private val aggregator = EventAggregator(maxUniqueRows = maxUniqueRows)
    private val detections = DetectionObserver()
    private val lock = Any()
    private val persistLock = Any()

    private val _state = MutableStateFlow(EngineSnapshot())
    val state: StateFlow<EngineSnapshot> = _state.asStateFlow()

    private var activeSession: ActiveTransportSession? = null
    private var checkpointExecutor: ScheduledExecutorService? = null
    private var currentSessionId: String? = null
    private var currentPackage: String = ""
    private var currentStartedAt: String = ""
    private var currentStoppedAt: String? = null
    private var currentAttachMode: AttachMode = AttachMode.SPAWN
    private var currentProfiles: Set<HookProfile> = HookProfile.ALL
    private var currentAvoidRootDetection: Boolean = false
    private var currentCaptureNetworkBodies: Boolean = true
    private var currentCodeShareSlugs: List<String> = emptyList()
    private var startedAtNanos: Long = 0L
    private var dirtyVersion: Long = 0L
    private var lastFlushedVersion: Long = -1L
    private var lastPersistedSessionPath: String? = null

    @Volatile
    private var pendingDisposeAck: CountDownLatch? = null

    @Volatile
    private var pendingDetachPersist: CountDownLatch? = null

    fun pingServer(address: String = DEFAULT_FRIDA_ADDRESS): Result<String> = runCatching {
        transport.pingServer(address)
    }

    fun fridaVersion(): Result<String> = runCatching {
        transport.fridaVersion()
    }

    fun listRunningProcesses(address: String = DEFAULT_FRIDA_ADDRESS): Result<List<RunningProcessInfo>> = runCatching {
        FridaNativeBridge.validateLoopbackAddress(address)
        transport.enumerateRunningProcesses(address.trim()).map { proc ->
            RunningProcessInfo(
                pid = proc.pid,
                name = TextBounds.truncate(proc.name, maxLength = 128),
                identifier = proc.identifier
                    ?.takeIf { it.isNotBlank() }
                    ?.let { TextBounds.truncate(it, maxLength = 128) },
            )
        }
    }

    fun startTrace(
        packageName: String,
        attachMode: AttachMode = AttachMode.SPAWN,
        profile: HookProfile,
        address: String = DEFAULT_FRIDA_ADDRESS,
        avoidRootDetection: Boolean = false,
        captureNetworkBodies: Boolean = true,
        codeShareScripts: List<CachedCodeShareScript> = emptyList(),
    ): Result<String> = startTrace(
        packageName = packageName,
        attachMode = attachMode,
        profiles = setOf(profile),
        address = address,
        avoidRootDetection = avoidRootDetection,
        captureNetworkBodies = captureNetworkBodies,
        codeShareScripts = codeShareScripts,
    )

    fun startTrace(
        packageName: String,
        attachMode: AttachMode = AttachMode.SPAWN,
        profiles: Set<HookProfile> = HookProfile.ALL,
        address: String = DEFAULT_FRIDA_ADDRESS,
        avoidRootDetection: Boolean = false,
        captureNetworkBodies: Boolean = true,
        codeShareScripts: List<CachedCodeShareScript> = emptyList(),
    ): Result<String> {
        val trimmedPkg = packageName.trim()
        if (trimmedPkg.isEmpty()) {
            return Result.failure(IllegalArgumentException("Target package name must not be blank"))
        }

        val effectiveProfiles = profiles.ifEmpty { HookProfile.ALL }

        awaitPendingDetachPersist()
        val (previousSession, previousExecutor) = detachActiveResourcesLocked()
        shutdownExecutorSafely(previousExecutor)
        closeSessionSafely(previousSession)

        val supersededToPersist: Pair<String, SessionReport>? = synchronized(lock) {
            val prevSid = currentSessionId
            if (prevSid != null && currentStoppedAt == null && _state.value.status == TraceStatus.RUNNING) {
                currentStoppedAt = nowIsoProvider()
                dirtyVersion += 1L
                buildReportLocked()?.let { prevSid to it }
            } else {
                null
            }
        }
        if (supersededToPersist != null) {
            persistFinalReport(supersededToPersist.first, supersededToPersist.second)
        }

        val sessionId = UUID.randomUUID().toString()
        val startedIso = nowIsoProvider()
        synchronized(lock) {
            currentSessionId = sessionId
            currentPackage = trimmedPkg
            currentStartedAt = startedIso
            currentStoppedAt = null
            currentAttachMode = attachMode
            currentProfiles = effectiveProfiles
            currentAvoidRootDetection = avoidRootDetection
            currentCaptureNetworkBodies = captureNetworkBodies
            currentCodeShareSlugs = codeShareScripts.map { it.fullSlug }
            startedAtNanos = clockNanos()
            dirtyVersion = 1L
            lastFlushedVersion = 0L
            lastPersistedSessionPath = null
            aggregator.clear()
            detections.clear()

            _state.value = EngineSnapshot(
                status = TraceStatus.CONNECTING,
                sessionId = sessionId,
                packageName = trimmedPkg,
                attachMode = attachMode,
                profiles = effectiveProfiles,
                avoidRootDetection = avoidRootDetection,
                captureNetworkBodies = captureNetworkBodies,
                codeShareScripts = currentCodeShareSlugs,
            )
        }

        return runCatching {
            val baseScript = scriptLoader?.invoke(effectiveProfiles)
                ?: scriptLoaderWithOptions?.invoke(effectiveProfiles, avoidRootDetection)
                ?: scriptLoaderWithFullOptions(effectiveProfiles, avoidRootDetection, captureNetworkBodies)
            val scriptSource = if (codeShareScripts.isEmpty()) {
                baseScript
            } else {
                baseScript + HookAssetLoader.buildCodeShareAppendix(codeShareScripts)
            }
            val callback = object : NativeSessionCallback {
                override fun onScriptMessage(messageJson: String) {
                    handleFridaMessage(sessionId, messageJson)
                }

                override fun onSessionDetached(reason: String, crashSummary: String) {
                    handleSessionDetached(sessionId, reason, crashSummary)
                }
            }

            // Never hold `lock` across blocking JNI calls: Frida's GLib thread may emit
            // onScriptMessage/onSessionDetached synchronously during frida_script_load_sync.
            val session = transport.startSession(
                address = address,
                packageName = trimmedPkg,
                attachMode = attachMode,
                scriptSource = scriptSource,
                callback = callback,
            )

            var superseded = false
            synchronized(lock) {
                if (currentSessionId == sessionId && _state.value.status == TraceStatus.CONNECTING) {
                    activeSession = session
                    startCheckpointSchedulerLocked(sessionId)
                    logger.info(
                        TAG,
                        "Started session $sessionId for $trimmedPkg (pid=${session.pid}, mode=$attachMode, avoidRootDetection=$avoidRootDetection)",
                    )
                    publishSnapshot(TraceStatus.RUNNING, pid = session.pid, error = null)
                } else {
                    superseded = true
                }
            }
            if (superseded) {
                closeSessionSafely(session)
            }
            sessionId
        }.onFailure { err ->
            val safeErr = TextBounds.truncate(err.message ?: err.javaClass.simpleName, 256)
            val executorToStop: ScheduledExecutorService?
            synchronized(lock) {
                executorToStop = if (currentSessionId == sessionId) {
                    val exec = checkpointExecutor
                    checkpointExecutor = null
                    if (currentStoppedAt == null) {
                        currentStoppedAt = nowIsoProvider()
                    }
                    detections.recordStartError(elapsedSeconds(), safeErr)
                    logger.error(TAG, "Start trace failed for $trimmedPkg", err)
                    publishSnapshot(TraceStatus.ERROR, pid = null, error = safeErr)
                    exec
                } else {
                    null
                }
            }
            shutdownExecutorSafely(executorToStop)
        }
    }

    fun stopTrace(): SessionReport? {
        awaitPendingDetachPersist()
        val (toClose, executorToStop) = detachActiveResourcesLocked()
        shutdownExecutorSafely(executorToStop)
        closeSessionSafely(toClose)

        val finalPair: Pair<String, SessionReport>? = synchronized(lock) {
            val sid = currentSessionId ?: return null
            if (currentStoppedAt == null) {
                currentStoppedAt = nowIsoProvider()
                dirtyVersion += 1L
            }
            val report = buildReportLocked() ?: return null
            sid to report
        }

        if (finalPair != null) {
            persistFinalReport(finalPair.first, finalPair.second)
        }

        return synchronized(lock) {
            val report = buildReportLocked()
            if (currentSessionId != null) {
                publishSnapshot(TraceStatus.STOPPED, pid = null, error = null)
            }
            report
        }
    }

    fun currentReport(): SessionReport? = synchronized(lock) {
        buildReportLocked()
    }

    fun exportReportJson(includeFullBodies: Boolean = false): String? {
        val report = synchronized(lock) { buildReportLocked() } ?: return null
        val effective = if (includeFullBodies) hydrateReportWithFullBodies(report) else report
        return json.encodeToString(effective)
    }

    fun listSavedSessions(): List<SessionMetadata> {
        awaitPendingDetachPersist()
        return sessionStore?.listSessions().orEmpty()
    }

    fun loadSavedSession(sessionId: String): SessionReport? {
        awaitPendingDetachPersist()
        return sessionStore?.loadSession(sessionId)
    }

    fun exportSessionJson(sessionId: String, includeFullBodies: Boolean = false): String? {
        awaitPendingDetachPersist()
        val report = sessionStore?.loadSession(sessionId) ?: return null
        val effective = if (includeFullBodies) hydrateReportWithFullBodies(report) else report
        return json.encodeToString(effective)
    }

    fun loadFullBody(sessionId: String, bodyId: String): StoredPayload? {
        awaitPendingDetachPersist()
        return payloadStore?.loadBody(sessionId, bodyId)
    }

    fun hasStoredBodies(sessionId: String?): Boolean {
        if (sessionId.isNullOrBlank()) return false
        awaitPendingDetachPersist()
        return payloadStore?.hasBodiesForSession(sessionId) == true
    }

    fun deleteSavedSession(sessionId: String): Boolean {
        awaitPendingDetachPersist()
        val deleted = sessionStore?.deleteSession(sessionId) ?: false
        runCatching { payloadStore?.deleteSessionBodies(sessionId) }
        return deleted
    }

    fun clearSavedSessions(): Int {
        awaitPendingDetachPersist()
        val deleted = sessionStore?.clearAllSessions() ?: 0
        runCatching { payloadStore?.clearAll() }
        return deleted
    }

    private fun hydrateReportWithFullBodies(report: SessionReport): SessionReport {
        val store = payloadStore ?: return report
        val storedMap = runCatching { store.loadAllForSession(report.sessionId) }
            .getOrDefault(emptyMap())
        if (storedMap.isEmpty()) return report

        val hydratedEvents = report.events.map { event ->
            val reqId = event.args["request_body_id"]
            val resId = event.args["response_body_id"]
            val reqPayload = reqId?.let { storedMap[it] }
            val resPayload = resId?.let { storedMap[it] }
            if (reqPayload == null && resPayload == null) {
                event
            } else {
                val updatedArgs = LinkedHashMap(event.args)
                if (reqPayload != null) {
                    updatedArgs["request_body"] = TextBounds.truncate(
                        reqPayload.bodyText,
                        maxLength = PayloadLimits.FULL_BODY_MAX_CHARS,
                    )
                    updatedArgs["request_body_truncated"] = "false"
                }
                if (resPayload != null) {
                    updatedArgs["response_body"] = TextBounds.truncate(
                        resPayload.bodyText,
                        maxLength = PayloadLimits.FULL_BODY_MAX_CHARS,
                    )
                    updatedArgs["response_body_truncated"] = "false"
                }
                event.copy(args = updatedArgs)
            }
        }
        return report.copy(events = hydratedEvents)
    }

    fun sessionStorageStats(): SessionStorageStats? {
        awaitPendingDetachPersist()
        return sessionStore?.storageStats()
    }

    private fun awaitPendingDetachPersist() {
        val latch = pendingDetachPersist ?: return
        runCatching { latch.await(2, TimeUnit.SECONDS) }
    }

    private fun detachActiveResourcesLocked(): Pair<ActiveTransportSession?, ScheduledExecutorService?> =
        synchronized(lock) {
            val session = activeSession
            activeSession = null
            val executor = checkpointExecutor
            checkpointExecutor = null
            session to executor
        }

    private fun startCheckpointSchedulerLocked(sessionId: String) {
        if (sessionStore == null || checkpointIntervalMs <= 0L) return
        val existing = checkpointExecutor
        if (existing != null) {
            checkpointExecutor = null
            existing.shutdownNow()
        }
        val executor = Executors.newSingleThreadScheduledExecutor { runnable ->
            Thread(runnable, "fridascope-checkpoint-$sessionId").apply {
                isDaemon = true
            }
        }
        checkpointExecutor = executor
        executor.scheduleWithFixedDelay(
            { flushCheckpointIfDirty(sessionId) },
            checkpointIntervalMs,
            checkpointIntervalMs,
            TimeUnit.MILLISECONDS,
        )
    }

    private fun shutdownExecutorSafely(executor: ScheduledExecutorService?) {
        if (executor == null) return
        runCatching {
            executor.shutdownNow()
            executor.awaitTermination(500, TimeUnit.MILLISECONDS)
        }
    }

    private fun flushCheckpointIfDirty(sessionId: String) {
        val store = sessionStore ?: return
        synchronized(persistLock) {
            val toFlush: Pair<SessionReport, Long>? = synchronized(lock) {
                if (currentSessionId != sessionId) return@synchronized null
                if (currentStoppedAt != null) return@synchronized null
                if (_state.value.status != TraceStatus.RUNNING) return@synchronized null
                if (dirtyVersion == lastFlushedVersion) return@synchronized null
                val report = buildReportLocked() ?: return@synchronized null
                report to dirtyVersion
            }
            if (toFlush == null) return
            val (report, version) = toFlush
            val savedFile = runCatching { store.saveAtomic(report) }
                .onFailure { err ->
                    val safeErr = TextBounds.truncate(err.message ?: err.javaClass.simpleName, 256)
                    logger.warn(TAG, "Checkpoint save failed for $sessionId: $safeErr")
                }
                .getOrNull() ?: return

            synchronized(lock) {
                if (currentSessionId == sessionId) {
                    lastFlushedVersion = version
                    lastPersistedSessionPath = savedFile.absolutePath
                    if (_state.value.persistedSessionPath != savedFile.absolutePath) {
                        _state.value = _state.value.copy(persistedSessionPath = savedFile.absolutePath)
                    }
                }
            }
        }
    }

    private fun persistFinalReport(sessionId: String, report: SessionReport) {
        val store = sessionStore ?: return
        synchronized(persistLock) {
            val savedFile = runCatching { store.saveAtomic(report) }
                .onFailure { err ->
                    logger.error(TAG, "Final session save failed for $sessionId", err)
                }
                .getOrNull() ?: return

            synchronized(lock) {
                if (currentSessionId == sessionId) {
                    lastPersistedSessionPath = savedFile.absolutePath
                    lastFlushedVersion = dirtyVersion
                }
            }
        }
    }

    private fun closeSessionSafely(session: ActiveTransportSession?) {
        if (session == null) return
        val ackLatch = CountDownLatch(1)
        pendingDisposeAck = ackLatch
        runCatching {
            session.postMessage("""{"type":"fridascope:dispose"}""")
            ackLatch.await(200, TimeUnit.MILLISECONDS)
        }
        pendingDisposeAck = null
        runCatching { session.close() }
    }

    private fun handleFridaMessage(sessionId: String, rawMessageJson: String) {
        synchronized(lock) {
            if (currentSessionId != sessionId || currentStoppedAt != null) return
            runCatching {
                val root = json.parseToJsonElement(rawMessageJson).jsonObject
                when (root["type"]?.jsonPrimitive?.contentOrNull) {
                    "send" -> {
                        val payload = root["payload"] ?: return
                        handleSendPayloadLocked(payload)
                    }
                    "error" -> {
                        val desc = root["description"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                        val stack = root["stack"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
                        val combined = when {
                            desc.isNotEmpty() && stack.isNotEmpty() && !stack.contains(desc) -> "$desc | $stack"
                            stack.isNotEmpty() -> stack
                            desc.isNotEmpty() -> desc
                            else -> "Frida script runtime error"
                        }
                        val safeDetail = TextBounds.truncate(combined, maxLength = 256)
                        detections.recordScriptError(elapsedSeconds(), safeDetail)
                        dirtyVersion += 1L
                        logger.warn(TAG, "Frida script error: $safeDetail")
                    }
                    "log" -> {
                        val payloadEl = root["payload"]
                        val logText = when (payloadEl) {
                            is JsonPrimitive -> payloadEl.content
                            null -> ""
                            else -> payloadEl.toString()
                        }
                        logger.info(TAG, "agent: $logText")
                        if (currentCodeShareSlugs.isNotEmpty() && logText.isNotBlank()) {
                            val level = root["level"]?.jsonPrimitive?.contentOrNull?.trim()
                                ?.ifBlank { "info" } ?: "info"
                            aggregator.record(
                                timestampSeconds = elapsedSeconds(),
                                category = "codeshare",
                                api = "CodeShare.log",
                                args = TextBounds.boundArgs(
                                    mapOf(
                                        "level" to level,
                                        "message" to TextBounds.truncate(logText, maxLength = 1024),
                                    ),
                                ),
                            )
                            dirtyVersion += 1L
                        }
                    }
                }
                publishSnapshot(_state.value.status, pid = activeSession?.pid, error = _state.value.lastError)
            }.onFailure { parseErr ->
                val safeErr = TextBounds.truncate(parseErr.message ?: "malformed message", 256)
                logger.warn(TAG, "Dropped malformed Frida message: $safeErr")
            }
        }
    }

    private fun handleSendPayloadLocked(payload: JsonElement) {
        val obj = payload as? JsonObject ?: return
        when (obj["kind"]?.jsonPrimitive?.contentOrNull) {
            "event" -> {
                ingestSingleEventLocked(obj)
                dirtyVersion += 1L
            }
            "batch" -> {
                val items = obj["events"]?.jsonArray ?: return
                for (item in items) {
                    (item as? JsonObject)?.let { ingestSingleEventLocked(it) }
                }
                if (items.isNotEmpty()) {
                    dirtyVersion += 1L
                }
            }
            "body_blob" -> {
                ingestBodyBlobLocked(obj)
            }
            "dropped" -> {
                val count = obj["count"]?.jsonPrimitive?.intOrNull
                    ?: obj["count"]?.jsonPrimitive?.doubleOrNull?.toInt()
                    ?: 0
                if (count > 0) {
                    aggregator.recordExternalDrops(count)
                    dirtyVersion += 1L
                }
            }
            "detection" -> {
                val detKind = obj["detection_kind"]?.jsonPrimitive?.contentOrNull ?: "probe"
                val signal = obj["signal"]?.jsonPrimitive?.contentOrNull ?: "unknown"
                val detail = obj["detail"]?.jsonPrimitive?.contentOrNull ?: ""
                detections.recordProbe(elapsedSeconds(), detKind, signal, detail)
                dirtyVersion += 1L
            }
            "warning" -> {
                val msg = obj["message"]?.jsonPrimitive?.contentOrNull ?: "hook warning"
                logger.warn(TAG, "hook warning: $msg")
            }
            "dispose-ack" -> {
                pendingDisposeAck?.countDown()
            }
        }
    }

    private fun ingestBodyBlobLocked(obj: JsonObject) {
        val store = payloadStore ?: return
        val sessionId = currentSessionId ?: return
        val bodyId = obj["body_id"]?.jsonPrimitive?.contentOrNull?.trim().orEmpty()
        if (!PayloadLimits.VALID_ID_REGEX.matches(bodyId)) return
        val rawText = obj["text"]?.jsonPrimitive?.contentOrNull ?: return
        if (rawText.isEmpty()) return

        val direction = obj["direction"]?.jsonPrimitive?.contentOrNull ?: "unknown"
        val contentType = obj["content_type"]?.jsonPrimitive?.contentOrNull ?: ""
        val byteLen = obj["byte_len"]?.jsonPrimitive?.intOrNull
            ?: obj["byte_len"]?.jsonPrimitive?.doubleOrNull?.toInt()
            ?: rawText.length

        val boundedFullBody = TextBounds.truncate(
            rawText,
            maxLength = PayloadLimits.FULL_BODY_MAX_CHARS,
        )
        runCatching {
            store.saveBody(
                sessionId = sessionId,
                bodyId = bodyId,
                direction = direction,
                contentType = contentType,
                originalBytes = byteLen,
                bodyText = boundedFullBody,
            )
        }.onFailure { err ->
            val safeErr = TextBounds.truncate(err.message ?: err.javaClass.simpleName, 256)
            logger.warn(TAG, "Failed to persist full network body $bodyId: $safeErr")
        }
    }

    private fun ingestSingleEventLocked(obj: JsonObject) {
        val category = TextBounds.truncate(
            obj["category"]?.jsonPrimitive?.contentOrNull ?: "unknown",
            maxLength = 64,
        )
        val api = TextBounds.truncate(
            obj["api"]?.jsonPrimitive?.contentOrNull ?: "unknown",
            maxLength = 128,
        )
        val rawArgsObj = obj["args"] as? JsonObject
        val rawArgs = LinkedHashMap<String, String>()
        if (rawArgsObj != null) {
            for ((k, v) in rawArgsObj) {
                rawArgs[k] = when (v) {
                    is JsonPrimitive -> v.content
                    else -> v.toString()
                }
            }
        }
        val boundedArgs = TextBounds.boundArgs(rawArgs)
        val eventTime = obj["t"]?.jsonPrimitive?.doubleOrNull
            ?.takeIf { it.isFinite() && it >= 0.0 }
            ?: elapsedSeconds()

        aggregator.record(
            timestampSeconds = roundMillis(eventTime),
            category = category,
            api = api,
            args = boundedArgs,
        )
    }

    private fun handleSessionDetached(sessionId: String, reason: String, crashSummary: String) {
        val toClose: ActiveTransportSession?
        val executorToStop: ScheduledExecutorService?
        val finalReport: SessionReport?
        val disconnectError: String?
        val persistLatch: CountDownLatch
        synchronized(lock) {
            if (currentSessionId != sessionId) return
            if (currentStoppedAt != null && activeSession == null && _state.value.status == TraceStatus.STOPPED) {
                return
            }
            detections.recordDetach(elapsedSeconds(), reason, crashSummary)
            if (currentStoppedAt == null) {
                currentStoppedAt = nowIsoProvider()
            }
            dirtyVersion += 1L
            toClose = activeSession
            activeSession = null
            executorToStop = checkpointExecutor
            checkpointExecutor = null
            val safeReason = TextBounds.truncate(reason, 128)
            disconnectError = if (reason == "server-terminated" || reason == "device-lost") {
                "frida-server disconnected ($safeReason); partial session saved."
            } else {
                null
            }
            logger.warn(TAG, "Session $sessionId detached: $safeReason")
            finalReport = buildReportLocked()
            persistLatch = CountDownLatch(1)
            pendingDetachPersist = persistLatch
            publishSnapshot(TraceStatus.STOPPED, pid = null, error = disconnectError)
        }

        // Perform executor shutdown, atomic persistence, and native handle teardown off Frida's
        // GLib callback thread so GLib never blocks or re-enters native locks.
        Thread({
            try {
                shutdownExecutorSafely(executorToStop)
                if (finalReport != null) {
                    persistFinalReport(sessionId, finalReport)
                    synchronized(lock) {
                        if (currentSessionId == sessionId) {
                            publishSnapshot(TraceStatus.STOPPED, pid = null, error = disconnectError)
                        }
                    }
                }
            } finally {
                persistLatch.countDown()
                synchronized(lock) {
                    if (pendingDetachPersist === persistLatch) {
                        pendingDetachPersist = null
                    }
                }
            }
            if (toClose != null) {
                runCatching { toClose.close() }
            }
        }, "fridascope-detach-cleanup-$sessionId").apply {
            isDaemon = true
            start()
        }
    }

    private fun buildReportLocked(): SessionReport? {
        val sid = currentSessionId ?: return null
        val orderedProfiles = HookProfile.entries
            .filter { it in currentProfiles }
            .map { it.id }
        return SessionReport(
            sessionId = sid,
            packageName = currentPackage,
            startedAt = currentStartedAt,
            stoppedAt = currentStoppedAt,
            mode = mode,
            profiles = orderedProfiles,
            events = aggregator.events(),
            summary = aggregator.summary(),
            detections = detections.snapshot(),
            droppedEvents = aggregator.droppedEvents(),
            avoidRootDetection = currentAvoidRootDetection,
            codeShareScripts = currentCodeShareSlugs,
        )
    }

    private fun publishSnapshot(status: TraceStatus, pid: Int?, error: String?) {
        val report = buildReportLocked()
        // Avoid O(N) pretty-print JSON serialization on Frida's GLib thread during active streaming;
        // serialize only when stopped/errored (or on-demand via exportReportJson()).
        val serializedReport = if (status == TraceStatus.STOPPED || status == TraceStatus.ERROR) {
            report?.let { json.encodeToString(it) }
        } else {
            null
        }
        _state.value = EngineSnapshot(
            status = status,
            sessionId = currentSessionId,
            packageName = currentPackage,
            pid = pid,
            attachMode = currentAttachMode,
            profiles = currentProfiles,
            avoidRootDetection = currentAvoidRootDetection,
            captureNetworkBodies = currentCaptureNetworkBodies,
            codeShareScripts = currentCodeShareSlugs,
            events = report?.events ?: emptyList(),
            summary = report?.summary ?: SessionSummary(),
            detections = report?.detections ?: emptyList(),
            droppedEvents = report?.droppedEvents ?: 0,
            lastError = error,
            reportJson = serializedReport,
            persistedSessionPath = lastPersistedSessionPath,
        )
    }

    private fun elapsedSeconds(): Double {
        val delta = (clockNanos() - startedAtNanos).coerceAtLeast(0L)
        return roundMillis(delta / 1_000_000_000.0)
    }

    private fun roundMillis(seconds: Double): Double =
        (seconds * 1000.0).roundToLong() / 1000.0
}
