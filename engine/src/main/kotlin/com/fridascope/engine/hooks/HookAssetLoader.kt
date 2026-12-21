package com.fridascope.engine.hooks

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
    ): String {
        val stream = HookAssetLoader::class.java.classLoader
            ?.getResourceAsStream(AGENT_BUNDLE_ASSET)
            ?: error("Missing bundled hook script resource: $AGENT_BUNDLE_ASSET. Run :engine:buildHookBundles.")
        val bundle = stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        return buildConfigPreamble(
            profiles = profiles,
            noiseFilter = noiseFilter,
            avoidRootDetection = avoidRootDetection,
            captureNetworkBodies = captureNetworkBodies,
        ) + bundle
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
