package com.fridascope.app

import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceStatus

/**
 * Resolves which CodeShare script slugs should be displayed in LiveReportScreen's
 * header badge across saved-session playback, active live tracing, and idle preview.
 */
fun resolveDisplayedCodeShareSlugs(
    viewingSaved: SessionReport?,
    engineState: EngineSnapshot,
    cachedLibrary: List<CachedCodeShareScript>,
): List<String> {
    if (viewingSaved != null) {
        return viewingSaved.codeShareScripts
    }
    val isActiveSession = engineState.status == TraceStatus.RUNNING ||
        engineState.status == TraceStatus.CONNECTING
    if (isActiveSession) {
        return engineState.codeShareScripts
    }
    return cachedLibrary.filter { it.enabled }.map { it.fullSlug }
}
