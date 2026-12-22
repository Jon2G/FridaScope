package com.fridascope.engine.hooks

import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.model.HookProfile
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

object HookAssetLoader {
    const val AGENT_BUNDLE_ASSET = "hooks/agent.bundle.js"

    @Serializable
    private data class AgentConfig(
        val profiles: List<String>,
        val noiseFilter: Boolean,
        val avoidRootDetection: Boolean = false,
        val captureNetworkBodies: Boolean = true,
    )

    private val compactJson = Json {
        encodeDefaults = true
    }

    fun buildConfigPreamble(
        profiles: Set<HookProfile>,
        noiseFilter: Boolean = true,
        avoidRootDetection: Boolean = false,
        captureNetworkBodies: Boolean = true,
    ): String {
        val orderedIds = HookProfile.entries
            .filter { it in profiles }
            .map { it.id }
        val configJson = compactJson.encodeToString(
            AgentConfig(
                profiles = orderedIds,
                noiseFilter = noiseFilter,
                avoidRootDetection = avoidRootDetection,
                captureNetworkBodies = captureNetworkBodies,
            )
        )
        return "globalThis.__FRIDASCOPE_CONFIG__ = $configJson;\n"
    }

    fun loadProfilesScript(
        profiles: Set<HookProfile>,
        noiseFilter: Boolean = true,
        avoidRootDetection: Boolean = false,
        captureNetworkBodies: Boolean = true,
        codeShareScripts: List<CachedCodeShareScript> = emptyList(),
    ): String {
        val stream = HookAssetLoader::class.java.classLoader
            ?.getResourceAsStream(AGENT_BUNDLE_ASSET)
            ?: error("Missing bundled hook script resource: $AGENT_BUNDLE_ASSET. Run :engine:buildHookBundles.")
        val bundle = stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        val base = buildConfigPreamble(
            profiles = profiles,
            noiseFilter = noiseFilter,
            avoidRootDetection = avoidRootDetection,
            captureNetworkBodies = captureNetworkBodies,
        ) + bundle
        return if (codeShareScripts.isEmpty()) {
            base
        } else {
            base + buildCodeShareAppendix(codeShareScripts)
        }
    }

    fun buildCodeShareAppendix(scripts: List<CachedCodeShareScript>): String {
        if (scripts.isEmpty()) return ""
        return buildString {
            append("\n// === FridaScope CodeShare Scripts ===\n")
            append("if (typeof globalThis.__FRIDASCOPE_PREPARE_CODESHARE__ === \"function\") {\n")
            append("  globalThis.__FRIDASCOPE_PREPARE_CODESHARE__();\n")
            append("}\n")
            scripts.forEachIndexed { idx, script ->
                val safeSlug = compactJson.encodeToString(script.fullSlug)
                append("\n;(function __fridascope_codeshare_").append(idx).append("() {\n")
                append("  try {\n")
                append("    if (typeof globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__ === \"function\") {\n")
                append("      globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__(").append(safeSlug).append(", \"loading\");\n")
                append("    }\n")
                append("    // --- CodeShare: ").append(script.fullSlug).append(" ---\n")
                append(script.source)
                append("\n    if (typeof globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__ === \"function\") {\n")
                append("      globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__(").append(safeSlug).append(", \"loaded\");\n")
                append("    }\n")
                append("  } catch (__fs_cs_err) {\n")
                append("    try {\n")
                append("      if (typeof globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__ === \"function\") {\n")
                append("        globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__(").append(safeSlug).append(", \"error\", String(__fs_cs_err));\n")
                append("      }\n")
                append("      send({ kind: \"warning\", message: \"CodeShare \" + ").append(safeSlug)
                append(" + \" error: \" + String(__fs_cs_err) });\n")
                append("    } catch (_) {}\n")
                append("  }\n")
                append("})();\n")
            }
        }
    }

    fun loadProfileScript(
        profile: HookProfile,
        noiseFilter: Boolean = true,
        avoidRootDetection: Boolean = false,
        captureNetworkBodies: Boolean = true,
    ): String = loadProfilesScript(
        profiles = setOf(profile),
        noiseFilter = noiseFilter,
        avoidRootDetection = avoidRootDetection,
        captureNetworkBodies = captureNetworkBodies,
    )
}
