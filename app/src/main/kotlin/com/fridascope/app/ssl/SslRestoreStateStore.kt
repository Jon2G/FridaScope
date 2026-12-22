package com.fridascope.app.ssl

import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.Properties

data class SslRestoreState(
    val installedUserCerts: Set<String> = emptySet(),
    val installedSystemCerts: Set<String> = emptySet(),
    val stagedDerByApp: Boolean = false,
    val systemTmpfsMountedByApp: Boolean = false,
    val hasRecordedPreviousProxy: Boolean = false,
    val previousGlobalHttpProxy: String? = null,
)

/**
 * Persists a small atomic manifest of every certificate filename and device setting
 * FridaScope has modified so the device can always be restored cleanly to its exact
 * original state — even after replacing or deleting the local CA inside FridaScope.
 */
class SslRestoreStateStore(
    private val sslDir: File,
) {
    private val lock = Any()

    private fun stateFile(): File = File(sslDir, "restore-state.properties")

    fun load(): SslRestoreState = synchronized(lock) {
        readLocked()
    }

    fun recordUserCertInstalled(certFileName: String): SslRestoreState = synchronized(lock) {
        val valid = SslCertInstallManager.requireValidCertFileName(certFileName)
        val updated = readLocked().let {
            it.copy(installedUserCerts = it.installedUserCerts + valid)
        }
        writeLocked(updated)
        updated
    }

    fun clearUserCerts(certFileNames: Collection<String>): SslRestoreState = synchronized(lock) {
        val toRemove = certFileNames.toSet()
        val updated = readLocked().let {
            it.copy(installedUserCerts = it.installedUserCerts - toRemove)
        }
        writeLocked(updated)
        updated
    }

    fun recordSystemCertInstalled(
        certFileName: String,
        mountedTmpfsByApp: Boolean,
    ): SslRestoreState = synchronized(lock) {
        val valid = SslCertInstallManager.requireValidCertFileName(certFileName)
        val current = readLocked()
        val updated = current.copy(
            installedSystemCerts = current.installedSystemCerts + valid,
            systemTmpfsMountedByApp = current.systemTmpfsMountedByApp || mountedTmpfsByApp,
        )
        writeLocked(updated)
        updated
    }

    fun clearSystemCerts(
        certFileNames: Collection<String>,
        unmountedOverlay: Boolean,
    ): SslRestoreState = synchronized(lock) {
        val toRemove = certFileNames.toSet()
        val current = readLocked()
        val remaining = current.installedSystemCerts - toRemove
        val updated = current.copy(
            installedSystemCerts = remaining,
            systemTmpfsMountedByApp = if (unmountedOverlay || remaining.isEmpty()) {
                false
            } else {
                current.systemTmpfsMountedByApp
            },
        )
        writeLocked(updated)
        updated
    }

    fun setStagedDerByApp(staged: Boolean): SslRestoreState = synchronized(lock) {
        val updated = readLocked().copy(stagedDerByApp = staged)
        writeLocked(updated)
        updated
    }

    fun recordPreviousGlobalProxyIfUnset(originalProxy: String?): SslRestoreState = synchronized(lock) {
        val current = readLocked()
        if (current.hasRecordedPreviousProxy) return current
        val normalized = AndroidProxySettingsController.normalizeGlobalProxyValue(originalProxy)
        val updated = current.copy(
            hasRecordedPreviousProxy = true,
            previousGlobalHttpProxy = normalized,
        )
        writeLocked(updated)
        updated
    }

    fun clearPreviousGlobalProxy(): SslRestoreState = synchronized(lock) {
        val updated = readLocked().copy(
            hasRecordedPreviousProxy = false,
            previousGlobalHttpProxy = null,
        )
        writeLocked(updated)
        updated
    }

    private fun readLocked(): SslRestoreState {
        val file = stateFile()
        if (!file.exists() || !file.isFile) return SslRestoreState()
        return runCatching {
            val props = Properties()
            file.inputStream().use { props.load(it) }
            val userCerts = parseCertSet(props.getProperty("installedUserCerts"))
            val sysCerts = parseCertSet(props.getProperty("installedSystemCerts"))
            val hasPrevProxy = props.getProperty("hasRecordedPreviousProxy") == "true"
            val prevProxy = props.getProperty("previousGlobalHttpProxy")
                ?.takeIf { it.isNotBlank() }
                ?.let { AndroidProxySettingsController.normalizeGlobalProxyValue(it) }
            SslRestoreState(
                installedUserCerts = userCerts,
                installedSystemCerts = sysCerts,
                stagedDerByApp = props.getProperty("stagedDerByApp") == "true",
                systemTmpfsMountedByApp = props.getProperty("systemTmpfsMountedByApp") == "true",
                hasRecordedPreviousProxy = hasPrevProxy,
                previousGlobalHttpProxy = if (hasPrevProxy) prevProxy else null,
            )
        }.getOrDefault(SslRestoreState())
    }

    private fun writeLocked(state: SslRestoreState) {
        Files.createDirectories(sslDir.toPath())
        val props = Properties().apply {
            setProperty("installedUserCerts", state.installedUserCerts.sorted().joinToString(","))
            setProperty("installedSystemCerts", state.installedSystemCerts.sorted().joinToString(","))
            setProperty("stagedDerByApp", state.stagedDerByApp.toString())
            setProperty("systemTmpfsMountedByApp", state.systemTmpfsMountedByApp.toString())
            setProperty("hasRecordedPreviousProxy", state.hasRecordedPreviousProxy.toString())
            setProperty("previousGlobalHttpProxy", state.previousGlobalHttpProxy.orEmpty())
        }
        val target = stateFile()
        val tmp = File(sslDir, "restore-state.properties.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                props.store(fos, "FridaScope SSL restore manifest")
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

    private fun parseCertSet(raw: String?): Set<String> {
        if (raw.isNullOrBlank()) return emptySet()
        return raw.split(',')
            .map { it.trim() }
            .filter { SslCertInstallManager.isValidCertFileName(it) }
            .toSet()
    }
}
