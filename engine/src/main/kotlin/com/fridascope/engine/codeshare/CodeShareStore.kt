package com.fridascope.engine.codeshare

import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption

/**
 * Atomic JSON persistence for downloaded Frida CodeShare scripts and their enabled state.
 */
class CodeShareStore(
    private val storeDir: File,
) {
    @Serializable
    private data class StoreEnvelope(
        val scripts: List<CachedCodeShareScript> = emptyList(),
    )

    private val lock = Any()
    private val json = Json {
        prettyPrint = true
        encodeDefaults = true
        ignoreUnknownKeys = true
    }

    private fun storeFile(): File = File(storeDir, "scripts.json")

    fun listScripts(): List<CachedCodeShareScript> = synchronized(lock) {
        readAllLocked()
    }

    fun getEnabledScripts(): List<CachedCodeShareScript> = synchronized(lock) {
        readAllLocked().filter { it.enabled }
    }

    fun getScript(fullSlug: String): CachedCodeShareScript? = synchronized(lock) {
        readAllLocked().firstOrNull { it.fullSlug.equals(fullSlug.trim(), ignoreCase = true) }
    }

    fun saveScript(script: CachedCodeShareScript): List<CachedCodeShareScript> = synchronized(lock) {
        val existing = readAllLocked().toMutableList()
        val idx = existing.indexOfFirst { it.fullSlug.equals(script.fullSlug, ignoreCase = true) }
        if (idx >= 0) {
            existing[idx] = script
        } else {
            existing.add(0, script)
        }
        writeAllLocked(existing)
        existing.toList()
    }

    fun setEnabled(fullSlug: String, enabled: Boolean): List<CachedCodeShareScript> = synchronized(lock) {
        val existing = readAllLocked().toMutableList()
        val idx = existing.indexOfFirst { it.fullSlug.equals(fullSlug.trim(), ignoreCase = true) }
        if (idx >= 0) {
            existing[idx] = existing[idx].copy(enabled = enabled)
            writeAllLocked(existing)
        }
        existing.toList()
    }

    fun deleteScript(fullSlug: String): List<CachedCodeShareScript> = synchronized(lock) {
        val existing = readAllLocked()
        val updated = existing.filterNot { it.fullSlug.equals(fullSlug.trim(), ignoreCase = true) }
        if (updated.size != existing.size) {
            writeAllLocked(updated)
        }
        updated
    }

    private fun readAllLocked(): List<CachedCodeShareScript> {
        val file = storeFile()
        if (!file.exists() || !file.isFile) return emptyList()
        return runCatching {
            json.decodeFromString<StoreEnvelope>(file.readText(Charsets.UTF_8)).scripts
        }.getOrDefault(emptyList())
    }

    private fun writeAllLocked(scripts: List<CachedCodeShareScript>) {
        Files.createDirectories(storeDir.toPath())
        val target = storeFile()
        val tmp = File(storeDir, "scripts.json.tmp")
        val encoded = json.encodeToString(StoreEnvelope(scripts))
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(encoded.toByteArray(Charsets.UTF_8))
                fos.flush()
                fos.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tmp.toPath(),
                    target.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } catch (err: Throwable) {
            runCatching { Files.deleteIfExists(tmp.toPath()) }
            throw err
        }
    }
}
