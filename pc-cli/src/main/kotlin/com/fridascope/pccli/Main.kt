package com.fridascope.pccli

import java.io.File
import java.util.Locale
import kotlin.system.exitProcess

internal object NativeLibraryLocator {
    const val JNI_PATH_PROPERTY = "fridascope.jni.path"
    const val JNI_PATH_ENV = "FRIDASCOPE_JNI_PATH"

    fun configureIfUnset(
        env: Map<String, String> = System.getenv(),
        osName: String = System.getProperty("os.name", ""),
        workingDir: File = File(System.getProperty("user.dir", ".")),
        codeSourceFile: File? = resolveCodeSourceFile(),
    ): String? {
        val existing = System.getProperty(JNI_PATH_PROPERTY)?.trim()
        if (!existing.isNullOrEmpty()) {
            return existing
        }

        val discovered = discoverNativeLibrary(
            env = env,
            osName = osName,
            workingDir = workingDir,
            codeSourceFile = codeSourceFile,
        )
        if (discovered != null) {
            System.setProperty(JNI_PATH_PROPERTY, discovered.absolutePath)
            return discovered.absolutePath
        }
        return null
    }

    internal fun discoverNativeLibrary(
        env: Map<String, String> = System.getenv(),
        osName: String = System.getProperty("os.name", ""),
        workingDir: File = File(System.getProperty("user.dir", ".")),
        codeSourceFile: File? = resolveCodeSourceFile(),
    ): File? {
        val envOverride = env[JNI_PATH_ENV]?.trim()?.takeIf { it.isNotEmpty() }
        if (envOverride != null) {
            val f = File(envOverride)
            if (f.isFile) return f
        }

        val lowerOs = osName.lowercase(Locale.US)
        val (libFileName, repoRelativeCandidates) = when {
            lowerOs.contains("win") -> "fridascope_jni.dll" to listOf(
                "engine/native/build-windows/Release/fridascope_jni.dll",
                "engine/native/build-windows/RelWithDebInfo/fridascope_jni.dll",
                "engine/native/build-windows/Debug/fridascope_jni.dll",
            )
            lowerOs.contains("mac") || lowerOs.contains("darwin") -> "libfridascope_jni.dylib" to listOf(
                "engine/native/build-macos/libfridascope_jni.dylib",
            )
            else -> "libfridascope_jni.so" to listOf(
                "engine/native/build-linux/libfridascope_jni.so",
            )
        }

        val candidates = ArrayList<File>()
        if (codeSourceFile != null) {
            val baseDir = if (codeSourceFile.isFile) codeSourceFile.parentFile else codeSourceFile
            if (baseDir != null) {
                // installDist / distZip layout: <appHome>/lib/<jar> -> <appHome>/lib/native/<lib>
                candidates.add(File(File(baseDir, "native"), libFileName))
                candidates.add(File(baseDir, libFileName))
                val appHome = baseDir.parentFile
                if (appHome != null) {
                    candidates.add(File(File(File(appHome, "lib"), "native"), libFileName))
                    candidates.add(File(File(appHome, "native"), libFileName))
                }
            }
        }

        candidates.add(File(File(File(workingDir, "lib"), "native"), libFileName))
        for (rel in repoRelativeCandidates) {
            candidates.add(File(workingDir, rel))
            workingDir.parentFile?.let { parent ->
                candidates.add(File(parent, rel))
            }
        }

        return candidates.firstOrNull { it.isFile }
    }

    private fun resolveCodeSourceFile(): File? = runCatching {
        val uri = NativeLibraryLocator::class.java.protectionDomain?.codeSource?.location?.toURI()
            ?: return null
        File(uri)
    }.getOrNull()
}

fun main(args: Array<String>) {
    NativeLibraryLocator.configureIfUnset()
    val exitCode = FridaScopeCli().execute(args)
    if (exitCode != 0) {
        exitProcess(exitCode)
    }
}
