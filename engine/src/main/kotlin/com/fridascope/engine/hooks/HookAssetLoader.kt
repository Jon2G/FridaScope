package com.fridascope.engine.hooks

import com.fridascope.engine.model.HookProfile

object HookAssetLoader {
    fun loadProfileScript(profile: HookProfile): String {
        val stream = HookAssetLoader::class.java.classLoader
            ?.getResourceAsStream(profile.assetPath)
            ?: error("Missing bundled hook script resource: ${profile.assetPath}. Run :engine:buildHookBundles.")
        return stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
    }
}
