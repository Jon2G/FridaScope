package com.fridascope.engine.transport

import com.fridascope.engine.jni.FridaNativeBridge
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.RunningProcessInfo
import com.fridascope.engine.redaction.SecretRedactor
import kotlinx.serialization.json.Json

interface ActiveTransportSession {
    val pid: Int
    fun postMessage(messageJson: String)
    fun close()
}

interface FridaTransport {
    fun fridaVersion(): String
    fun pingServer(address: String): String
    fun enumerateRunningProcesses(address: String): List<RunningProcessInfo> = emptyList()
    fun startSession(
        address: String,
        packageName: String,
        attachMode: AttachMode,
        scriptSource: String,
        callback: NativeSessionCallback,
    ): ActiveTransportSession
}

class JniFridaTransport : FridaTransport {
    companion object {
        private val json = Json {
            ignoreUnknownKeys = true
        }

        internal fun parseAndRedactProcessesJson(rawJson: String): List<RunningProcessInfo> {
            val parsed = json.decodeFromString<List<RunningProcessInfo>>(rawJson)
            return parsed.map { proc ->
                RunningProcessInfo(
                    pid = proc.pid,
                    name = SecretRedactor.redactAndTruncate(proc.name, maxLength = 128),
                    identifier = proc.identifier
                        ?.takeIf { it.isNotBlank() }
                        ?.let { SecretRedactor.redactAndTruncate(it, maxLength = 128) },
                )
            }
        }
    }

    override fun fridaVersion(): String {
        FridaNativeBridge.ensureLoaded()
        return FridaNativeBridge.nativeGetFridaVersion()
    }

    override fun pingServer(address: String): String {
        FridaNativeBridge.validateLoopbackAddress(address)
        FridaNativeBridge.ensureLoaded()
        return FridaNativeBridge.nativePingServer(address.trim())
    }

    override fun enumerateRunningProcesses(address: String): List<RunningProcessInfo> {
        FridaNativeBridge.validateLoopbackAddress(address)
        FridaNativeBridge.ensureLoaded()
        val rawBytes = FridaNativeBridge.nativeEnumerateRunningProcessesUtf8(address.trim())
        return parseAndRedactProcessesJson(String(rawBytes, Charsets.UTF_8))
    }

    override fun startSession(
        address: String,
        packageName: String,
        attachMode: AttachMode,
        scriptSource: String,
        callback: NativeSessionCallback,
    ): ActiveTransportSession {
        FridaNativeBridge.validateLoopbackAddress(address)
        require(packageName.isNotBlank()) { "Target package name must not be blank" }
        FridaNativeBridge.ensureLoaded()

        val handle = FridaNativeBridge.nativeStartSession(
            address = address.trim(),
            packageName = packageName.trim(),
            spawnMode = attachMode == AttachMode.SPAWN,
            scriptSource = scriptSource,
            callback = callback,
        )
        require(handle != 0L) { "Native Frida bridge returned a null session handle" }
        val pid = FridaNativeBridge.nativeGetSessionPid(handle)
        return JniActiveSession(handle, pid)
    }

    private class JniActiveSession(
        private var handle: Long,
        override val pid: Int,
    ) : ActiveTransportSession {
        @Synchronized
        override fun postMessage(messageJson: String) {
            if (handle != 0L) {
                FridaNativeBridge.nativePostMessage(handle, messageJson)
            }
        }

        @Synchronized
        override fun close() {
            if (handle != 0L) {
                val toClose = handle
                handle = 0L
                FridaNativeBridge.nativeStopSession(toClose)
            }
        }
    }
}
