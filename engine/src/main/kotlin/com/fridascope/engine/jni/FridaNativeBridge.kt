package com.fridascope.engine.jni

import java.io.File

interface NativeSessionCallback {
    fun onScriptMessage(messageJson: String)
    fun onSessionDetached(reason: String, crashSummary: String)

    /**
     * JNI entry points receiving raw UTF-8 bytes so standard 4-byte UTF-8 (emoji / non-BMP)
     * never trips Android ART's Modified UTF-8 check inside NewStringUTF.
     */
    fun onScriptMessageUtf8(messageBytes: ByteArray) {
        onScriptMessage(String(messageBytes, Charsets.UTF_8))
    }

    fun onSessionDetachedUtf8(reasonBytes: ByteArray, crashSummaryBytes: ByteArray) {
        onSessionDetached(
            String(reasonBytes, Charsets.UTF_8),
            String(crashSummaryBytes, Charsets.UTF_8),
        )
    }
}

object FridaNativeBridge {
    private const val LIB_NAME = "fridascope_jni"

    @Volatile
    private var loaded = false

    fun ensureLoaded() {
        if (loaded) return
        synchronized(this) {
            if (!loaded) {
                val explicitPath = resolveExplicitLibraryPath()
                if (explicitPath != null) {
                    System.load(explicitPath)
                } else {
                    System.loadLibrary(LIB_NAME)
                }
                loaded = true
            }
        }
    }

    internal fun resolveExplicitLibraryPath(
        propertyValue: String? = System.getProperty("fridascope.jni.path"),
        envValue: String? = System.getenv("FRIDASCOPE_JNI_PATH"),
    ): String? {
        val candidates = listOfNotNull(
            propertyValue?.trim()?.takeIf { it.isNotEmpty() },
            envValue?.trim()?.takeIf { it.isNotEmpty() },
        )
        for (candidate in candidates) {
            val file = File(candidate)
            if (file.isFile) {
                return file.absolutePath
            }
        }
        return null
    }

    fun validateLoopbackAddress(address: String) {
        val trimmed = address.trim()
        val match = Regex("""^127\.0\.0\.1:(\d{1,5})$""").matchEntire(trimmed)
            ?: throw IllegalArgumentException(
                "frida-server address must be loopback-only (127.0.0.1:<port>), got '$address'"
            )
        val port = match.groupValues[1].toIntOrNull()
        require(port != null && port in 1..65535) {
            "Invalid loopback port in address '$address'"
        }
    }

    external fun nativeGetFridaVersion(): String

    external fun nativePingServer(address: String): String

    external fun nativeEnumerateRunningProcessesUtf8(address: String): ByteArray

    external fun nativeStartSession(
        address: String,
        packageName: String,
        spawnMode: Boolean,
        scriptSource: String,
        callback: NativeSessionCallback,
    ): Long

    external fun nativeGetSessionPid(handle: Long): Int

    external fun nativePostMessage(handle: Long, messageJson: String)

    external fun nativeStopSession(handle: Long)
}
