package com.fridascope.engine.persistence

import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.SessionMetadata
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.SessionStorageStats
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.text.TextBounds
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.time.Instant
import java.time.OffsetDateTime

/**
 * Atomic canonical JSON persistence for redacted trace sessions with bounded retention.
 */
class SessionStore(
    private val sessionsDir: File,
    val maxSessions: Int = DEFAULT_MAX_SESSIONS,
    val maxTotalBytes: Long = DEFAULT_MAX_TOTAL_BYTES,
    private val onSessionPruned: ((String) -> Unit)? = null,
) {
    companion object {
        const val DEFAULT_MAX_SESSIONS: Int = 50
        const val DEFAULT_MAX_TOTAL_BYTES: Long = 50L * 1024L * 1024L
        internal const val STALE_TMP_MAX_AGE_MS: Long = 5L * 60L * 1000L
        private const val HEADER_PEEK_BYTES: Int = 4096
        private val VALID_SESSION_ID_REGEX = Regex("""^[A-Za-z0-9_-]{1,64}$""")
        private val STARTED_AT_FIELD_REGEX = Regex(""""started_at"\s*:\s*"([^"]+)"""")
    }

    init {
        require(maxSessions >= 1) { "maxSessions must be >= 1, got $maxSessions" }
        require(maxTotalBytes >= 1L) { "maxTotalBytes must be >= 1, got $maxTotalBytes" }
    }

    private val writeLock = Any()

    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    private data class PruneCandidate(
        val file: File,
        val sizeBytes: Long,
        val lastModifiedMs: Long,
        val startedAt: Instant?,
    )

    fun sessionFile(sessionId: String): File {
        validateSessionId(sessionId)
        return File(sessionsDir, "$sessionId.json")
    }

    fun saveAtomic(report: SessionReport): File {
        validateSessionId(report.sessionId)
        val bounded = boundReport(report)
        val encoded = json.encodeToString(bounded)
        val targetFile = sessionFile(bounded.sessionId)
        val tmpFile = File(sessionsDir, "${bounded.sessionId}.json.tmp")

        synchronized(writeLock) {
            Files.createDirectories(sessionsDir.toPath())
            try {
                FileOutputStream(tmpFile).use { fos ->
                    fos.write(encoded.toByteArray(Charsets.UTF_8))
                    fos.flush()
                    fos.fd.sync()
                }
                val tmpPath = tmpFile.toPath()
                val targetPath = targetFile.toPath()
                try {
                    Files.move(
                        tmpPath,
                        targetPath,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                } catch (_: AtomicMoveNotSupportedException) {
                    Files.move(
                        tmpPath,
                        targetPath,
                        StandardCopyOption.REPLACE_EXISTING,
                    )
                }
            } catch (err: Throwable) {
                runCatching { Files.deleteIfExists(tmpFile.toPath()) }
                throw err
            }
            pruneToBoundsLocked(protectedSessionId = bounded.sessionId)
        }
        return targetFile
    }

    fun pruneToBounds(protectedSessionId: String? = null): Int {
        if (protectedSessionId != null) {
            validateSessionId(protectedSessionId)
        }
        return synchronized(writeLock) {
            pruneToBoundsLocked(protectedSessionId = protectedSessionId)
        }
    }

    fun deleteSession(sessionId: String): Boolean {
        val targetFile = sessionFile(sessionId)
        return synchronized(writeLock) {
            val tmpFile = File(sessionsDir, "$sessionId.json.tmp")
            runCatching { Files.deleteIfExists(tmpFile.toPath()) }
            runCatching { Files.deleteIfExists(targetFile.toPath()) }.getOrDefault(false)
        }
    }

    fun clearAllSessions(): Int = synchronized(writeLock) {
        if (!sessionsDir.exists() || !sessionsDir.isDirectory) {
            return 0
        }
        val files = sessionsDir.listFiles() ?: return 0
        var deletedSessions = 0
        for (file in files) {
            if (!file.isFile) continue
            when {
                isSessionJsonFile(file) -> {
                    if (runCatching { Files.deleteIfExists(file.toPath()) }.getOrDefault(false)) {
                        deletedSessions += 1
                    }
                }
                file.name.endsWith(".tmp") -> {
                    runCatching { Files.deleteIfExists(file.toPath()) }
                }
            }
        }
        deletedSessions
    }

    fun storageStats(): SessionStorageStats = synchronized(writeLock) {
        if (!sessionsDir.exists() || !sessionsDir.isDirectory) {
            return SessionStorageStats(
                sessionCount = 0,
                totalBytes = 0L,
                maxSessions = maxSessions,
                maxTotalBytes = maxTotalBytes,
            )
        }
        val jsonFiles = sessionsDir.listFiles { file -> isSessionJsonFile(file) } ?: emptyArray()
        SessionStorageStats(
            sessionCount = jsonFiles.size,
            totalBytes = jsonFiles.sumOf { it.length() },
            maxSessions = maxSessions,
            maxTotalBytes = maxTotalBytes,
        )
    }

    fun loadSession(sessionId: String): SessionReport? {
        val file = sessionFile(sessionId)
        if (!file.exists() || !file.isFile) return null
        return runCatching {
            json.decodeFromString<SessionReport>(file.readText(Charsets.UTF_8))
        }.getOrNull()
    }

    fun listSessions(): List<SessionMetadata> {
        if (!sessionsDir.exists() || !sessionsDir.isDirectory) {
            return emptyList()
        }
        val candidates = sessionsDir.listFiles { file -> isSessionJsonFile(file) } ?: return emptyList()

        return candidates.mapNotNull { file ->
            val report = runCatching {
                json.decodeFromString<SessionReport>(file.readText(Charsets.UTF_8))
            }.getOrNull() ?: return@mapNotNull null

            SessionMetadata(
                sessionId = report.sessionId,
                packageName = report.packageName,
                startedAt = report.startedAt,
                stoppedAt = report.stoppedAt,
                mode = report.mode,
                profiles = report.profiles,
                eventCount = report.events.sumOf { it.count },
                detectionCount = report.detections.size,
                droppedEvents = report.droppedEvents,
                avoidRootDetection = report.avoidRootDetection,
                filePath = file.absolutePath,
            )
        }.sortedWith(
            compareByDescending<SessionMetadata> { parseTimestampOrNull(it.startedAt) ?: Instant.EPOCH }
                .thenByDescending { it.startedAt }
                .thenBy { it.sessionId }
        )
    }

    private fun pruneToBoundsLocked(protectedSessionId: String?): Int {
        if (!sessionsDir.exists() || !sessionsDir.isDirectory) {
            return 0
        }
        val allFiles = sessionsDir.listFiles() ?: return 0
        val nowMs = System.currentTimeMillis()

        val jsonFiles = ArrayList<File>()
        for (file in allFiles) {
            if (!file.isFile) continue
            if (file.name.endsWith(".tmp")) {
                if (nowMs - file.lastModified() > STALE_TMP_MAX_AGE_MS) {
                    runCatching { Files.deleteIfExists(file.toPath()) }
                }
            } else if (isSessionJsonFile(file)) {
                jsonFiles.add(file)
            }
        }

        var count = jsonFiles.size
        var totalBytes = jsonFiles.sumOf { it.length() }
        if (count <= maxSessions && totalBytes <= maxTotalBytes) {
            return 0
        }

        val protectedFileName = protectedSessionId?.let { "$it.json" }
        val candidates = jsonFiles.map { file ->
            PruneCandidate(
                file = file,
                sizeBytes = file.length(),
                lastModifiedMs = file.lastModified(),
                startedAt = extractStartedAtOrNull(file),
            )
        }.sortedWith(
            compareBy<PruneCandidate> { it.startedAt ?: Instant.ofEpochMilli(it.lastModifiedMs) }
                .thenBy { it.lastModifiedMs }
                .thenBy { it.file.name }
        )

        var deleted = 0
        for (candidate in candidates) {
            if (count <= maxSessions && totalBytes <= maxTotalBytes) {
                break
            }
            if (protectedFileName != null && candidate.file.name == protectedFileName) {
                continue
            }
            val removed = runCatching { Files.deleteIfExists(candidate.file.toPath()) }.getOrDefault(false)
            if (removed) {
                count -= 1
                totalBytes = (totalBytes - candidate.sizeBytes).coerceAtLeast(0L)
                deleted += 1
                val prunedSid = candidate.file.name.removeSuffix(".json")
                runCatching { onSessionPruned?.invoke(prunedSid) }
            }
        }
        return deleted
    }

    private fun isSessionJsonFile(file: File): Boolean =
        file.isFile && file.name.endsWith(".json") && !file.name.endsWith(".tmp")

    private fun extractStartedAtOrNull(file: File): Instant? = runCatching {
        val buf = ByteArray(HEADER_PEEK_BYTES)
        val read = FileInputStream(file).use { fis -> fis.read(buf) }
        if (read <= 0) return null
        val header = String(buf, 0, read, Charsets.UTF_8)
        val match = STARTED_AT_FIELD_REGEX.find(header) ?: return null
        parseTimestampOrNull(match.groupValues[1])
    }.getOrNull()

    private fun validateSessionId(sessionId: String) {
        require(VALID_SESSION_ID_REGEX.matches(sessionId)) {
            "Invalid session_id '$sessionId': must match ^[A-Za-z0-9_-]{1,64}$"
        }
    }

    private fun boundReport(report: SessionReport): SessionReport {
        val safeEvents = report.events.map { event ->
            TraceEvent(
                t = event.t,
                category = TextBounds.truncate(event.category, maxLength = 64),
                api = TextBounds.truncate(event.api, maxLength = 128),
                args = TextBounds.boundArgs(event.args),
                count = event.count,
            )
        }
        val safeSummary = SessionSummary(
            byCategory = report.summary.byCategory,
            hosts = report.summary.hosts.map { TextBounds.truncate(it, maxLength = 256) },
        )
        val safeDetections = report.detections.map { detection ->
            DetectionRecord(
                t = detection.t,
                kind = TextBounds.truncate(detection.kind, maxLength = 64),
                signal = TextBounds.truncate(detection.signal, maxLength = 128),
                detail = TextBounds.truncate(detection.detail, maxLength = 256),
            )
        }
        return report.copy(
            events = safeEvents,
            summary = safeSummary,
            detections = safeDetections,
        )
    }

    private fun parseTimestampOrNull(iso: String): Instant? =
        runCatching { OffsetDateTime.parse(iso).toInstant() }.getOrNull()
}
