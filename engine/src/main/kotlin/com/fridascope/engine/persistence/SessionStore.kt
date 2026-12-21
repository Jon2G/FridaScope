package com.fridascope.engine.persistence

import com.fridascope.engine.model.DetectionRecord
import com.fridascope.engine.model.SessionMetadata
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.SessionSummary
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.redaction.SecretRedactor
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.time.Instant
import java.time.OffsetDateTime

/**
 * Atomic canonical JSON persistence for redacted trace sessions.
 */
class SessionStore(
    private val sessionsDir: File,
) {
    companion object {
        private val VALID_SESSION_ID_REGEX = Regex("""^[A-Za-z0-9_-]{1,64}$""")
    }

    private val writeLock = Any()

    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    fun sessionFile(sessionId: String): File {
        validateSessionId(sessionId)
        return File(sessionsDir, "$sessionId.json")
    }

    fun saveAtomic(report: SessionReport): File {
        validateSessionId(report.sessionId)
        val redacted = redactReport(report)
        val encoded = json.encodeToString(redacted)
        val targetFile = sessionFile(redacted.sessionId)
        val tmpFile = File(sessionsDir, "${redacted.sessionId}.json.tmp")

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
        }
        return targetFile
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
        val candidates = sessionsDir.listFiles { file ->
            file.isFile && file.name.endsWith(".json") && !file.name.endsWith(".tmp")
        } ?: return emptyList()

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
                filePath = file.absolutePath,
            )
        }.sortedWith(
            compareByDescending<SessionMetadata> { parseTimestampOrNull(it.startedAt) ?: Instant.EPOCH }
                .thenByDescending { it.startedAt }
                .thenBy { it.sessionId }
        )
    }

    private fun validateSessionId(sessionId: String) {
        require(VALID_SESSION_ID_REGEX.matches(sessionId)) {
            "Invalid session_id '$sessionId': must match ^[A-Za-z0-9_-]{1,64}$"
        }
    }

    private fun redactReport(report: SessionReport): SessionReport {
        val safeEvents = report.events.map { event ->
            TraceEvent(
                t = event.t,
                category = SecretRedactor.redactAndTruncate(event.category, maxLength = 64),
                api = SecretRedactor.redactAndTruncate(event.api, maxLength = 128),
                args = SecretRedactor.redactArgs(event.args),
                count = event.count,
            )
        }
        val safeSummary = SessionSummary(
            byCategory = report.summary.byCategory,
            hosts = report.summary.hosts.map { SecretRedactor.redactAndTruncate(it, maxLength = 256) },
        )
        val safeDetections = report.detections.map { detection ->
            DetectionRecord(
                t = detection.t,
                kind = SecretRedactor.redactAndTruncate(detection.kind, maxLength = 64),
                signal = SecretRedactor.redactAndTruncate(detection.signal, maxLength = 128),
                detail = SecretRedactor.redactAndTruncate(detection.detail, maxLength = 256),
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
