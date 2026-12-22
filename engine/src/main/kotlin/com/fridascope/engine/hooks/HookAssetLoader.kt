package com.fridascope.engine.hooks

import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.model.HookProfile
import kotlinx.serialization.Serializable
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

data class ScriptSegment(
    val name: String,
    val kind: String,
    val startLine: Int,
    val endLine: Int,
    val codeShareSlug: String? = null,
    val wrapperToken: String? = null,
)

data class ScriptErrorAttribution(
    val scriptName: String,
    val isCodeShare: Boolean,
    val codeShareSlug: String? = null,
    val localLine: Int? = null,
)

data class ScriptSourceMap(
    val segments: List<ScriptSegment>,
) {
    companion object {
        val EMPTY = ScriptSourceMap(emptyList())
        private val WRAPPER_TOKEN_REGEX = Regex("""__fridascope_cs_(\d+)_""")
        private val STACK_LINE_REGEX = Regex("""(?::|line\s+)(\d+)(?::\d+|\)|\s|$)""", RegexOption.IGNORE_CASE)
    }

    fun resolve(
        lineNumber: Int? = null,
        stack: String? = null,
        description: String? = null,
    ): ScriptErrorAttribution {
        if (segments.isEmpty()) {
            return ScriptErrorAttribution(
                scriptName = "FridaScope built-in agent",
                isCodeShare = false,
            )
        }

        // 1. Direct line number inside a CodeShare segment wins immediately
        if (lineNumber != null && lineNumber > 0) {
            val directSeg = findSegmentByLine(lineNumber)
            if (directSeg != null && directSeg.codeShareSlug != null) {
                return toAttribution(directSeg, lineNumber)
            }
        }

        // 2. Check stack frames for CodeShare origin BEFORE blaming the built-in agent:
        //    when a CodeShare script calls bundled frida-java-bridge (e.g. Java.use / $new /
        //    overload) or a compat shim that throws, the top frame / lineNumber is inside
        //    agent.bundle.js (throwOverloadError), while the caller frame is in the CodeShare script.
        if (!stack.isNullOrBlank()) {
            for (m in WRAPPER_TOKEN_REGEX.findAll(stack)) {
                val idx = m.groupValues[1].toIntOrNull() ?: continue
                val seg = segments.firstOrNull { it.wrapperToken == "__fridascope_cs_${idx}_" }
                if (seg != null) {
                    val matchedLine = findFirstLineInSegment(stack, seg)
                    return toAttribution(seg, matchedLine)
                }
            }
            val stackLines = STACK_LINE_REGEX.findAll(stack)
                .mapNotNull { it.groupValues[1].toIntOrNull() }
                .filter { it > 0 }
                .toList()
            for (ln in stackLines) {
                val seg = findSegmentByLine(ln)
                if (seg != null && seg.codeShareSlug != null) {
                    return toAttribution(seg, ln)
                }
            }
        }

        // 3. Direct line number inside the built-in agent (no CodeShare caller found in stack)
        if (lineNumber != null && lineNumber > 0) {
            findSegmentByLine(lineNumber)?.let { seg ->
                return toAttribution(seg, lineNumber)
            }
        }

        // 4. Fallback: any remaining stack line number matching a segment
        if (!stack.isNullOrBlank()) {
            val stackLines = STACK_LINE_REGEX.findAll(stack)
                .mapNotNull { it.groupValues[1].toIntOrNull() }
                .filter { it > 0 }
                .toList()
            for (ln in stackLines) {
                val seg = findSegmentByLine(ln)
                if (seg != null) {
                    return toAttribution(seg, ln)
                }
            }
        }

        // 5. Parse line numbers from description (e.g. QuickJS SyntaxError during script compilation)
        if (!description.isNullOrBlank()) {
            val descLines = STACK_LINE_REGEX.findAll(description)
                .mapNotNull { it.groupValues[1].toIntOrNull() }
                .filter { it > 0 }
                .toList()
            for (ln in descLines) {
                val seg = findSegmentByLine(ln)
                if (seg != null) {
                    return toAttribution(seg, ln)
                }
            }
        }

        val hasCodeShare = segments.any { it.codeShareSlug != null }
        return ScriptErrorAttribution(
            scriptName = if (hasCodeShare) "Frida script" else "FridaScope built-in agent",
            isCodeShare = false,
        )
    }

    private fun findSegmentByLine(line: Int): ScriptSegment? =
        segments.firstOrNull { line in it.startLine..it.endLine }

    private fun findFirstLineInSegment(text: String, seg: ScriptSegment): Int? =
        STACK_LINE_REGEX.findAll(text)
            .mapNotNull { it.groupValues[1].toIntOrNull() }
            .firstOrNull { it in seg.startLine..seg.endLine }

    private fun toAttribution(seg: ScriptSegment, globalLine: Int?): ScriptErrorAttribution {
        val local = if (globalLine != null && globalLine >= seg.startLine) {
            globalLine - seg.startLine + 1
        } else {
            null
        }
        return ScriptErrorAttribution(
            scriptName = seg.name,
            isCodeShare = seg.codeShareSlug != null,
            codeShareSlug = seg.codeShareSlug,
            localLine = local,
        )
    }
}

data class ComposedAgentScript(
    val source: String,
    val sourceMap: ScriptSourceMap,
)

object HookAssetLoader {
    const val AGENT_BUNDLE_ASSET = "hooks/agent.bundle.js"
    const val BUILTIN_SCRIPT_NAME = "FridaScope built-in agent"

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
    ): String = composeProfilesScript(
        profiles = profiles,
        noiseFilter = noiseFilter,
        avoidRootDetection = avoidRootDetection,
        captureNetworkBodies = captureNetworkBodies,
        codeShareScripts = codeShareScripts,
    ).source

    fun composeProfilesScript(
        profiles: Set<HookProfile>,
        noiseFilter: Boolean = true,
        avoidRootDetection: Boolean = false,
        captureNetworkBodies: Boolean = true,
        codeShareScripts: List<CachedCodeShareScript> = emptyList(),
    ): ComposedAgentScript {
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
        return composeWithCodeShare(base, codeShareScripts)
    }

    fun composeWithCodeShare(
        baseScript: String,
        scripts: List<CachedCodeShareScript>,
    ): ComposedAgentScript {
        val baseLineCount = countLines(baseScript)
        val segments = ArrayList<ScriptSegment>()
        segments.add(
            ScriptSegment(
                name = BUILTIN_SCRIPT_NAME,
                kind = "builtin",
                startLine = 1,
                endLine = baseLineCount.coerceAtLeast(1),
            ),
        )
        if (scripts.isEmpty()) {
            return ComposedAgentScript(
                source = baseScript,
                sourceMap = ScriptSourceMap(segments),
            )
        }

        val sb = StringBuilder(baseScript)
        if (sb.isNotEmpty() && sb[sb.length - 1] != '\n') {
            sb.append('\n')
        }
        sb.append("// === FridaScope CodeShare Scripts ===\n")
        sb.append("if (typeof globalThis.__FRIDASCOPE_PREPARE_CODESHARE__ === \"function\") {\n")
        sb.append("  globalThis.__FRIDASCOPE_PREPARE_CODESHARE__();\n")
        sb.append("}\n")

        scripts.forEachIndexed { idx, script ->
            val safeSlug = compactJson.encodeToString(script.fullSlug)
            val safeIdent = script.fullSlug.replace(Regex("[^A-Za-z0-9_]"), "_").take(40)
            val wrapperToken = "__fridascope_cs_${idx}_"
            sb.append("\n;(function ").append(wrapperToken).append(safeIdent).append("() {\n")
            sb.append("  try {\n")
            sb.append("    if (typeof globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__ === \"function\") {\n")
            sb.append("      globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__(").append(safeSlug).append(", \"loading\");\n")
            sb.append("    }\n")
            sb.append("    // --- CodeShare: ").append(script.fullSlug).append(" ---\n")

            val scriptStartLine = countNewlines(sb) + 1
            sb.append(script.source)
            val scriptEndLine = countNewlines(sb) + 1
            segments.add(
                ScriptSegment(
                    name = "CodeShare: ${script.fullSlug}",
                    kind = "codeshare",
                    startLine = scriptStartLine,
                    endLine = scriptEndLine.coerceAtLeast(scriptStartLine),
                    codeShareSlug = script.fullSlug,
                    wrapperToken = wrapperToken,
                ),
            )

            sb.append("\n    if (typeof globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__ === \"function\") {\n")
            sb.append("      globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__(").append(safeSlug).append(", \"loaded\");\n")
            sb.append("    }\n")
            sb.append("  } catch (__fs_cs_err) {\n")
            sb.append("    try {\n")
            sb.append("      var __fs_cs_msg = String(__fs_cs_err);\n")
            sb.append("      var __fs_cs_stack = (__fs_cs_err && __fs_cs_err.stack) ? String(__fs_cs_err.stack) : \"\";\n")
            sb.append("      if (typeof globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__ === \"function\") {\n")
            sb.append("        globalThis.__FRIDASCOPE_NOTIFY_CODESHARE__(").append(safeSlug).append(", \"error\", __fs_cs_msg);\n")
            sb.append("      }\n")
            sb.append("      send({ kind: \"script_error\", script: ").append(safeSlug)
            sb.append(", detail: __fs_cs_msg, stack: __fs_cs_stack });\n")
            sb.append("      send({ kind: \"warning\", message: \"CodeShare \" + ").append(safeSlug)
            sb.append(" + \" error: \" + __fs_cs_msg });\n")
            sb.append("    } catch (_) {}\n")
            sb.append("  }\n")
            sb.append("})();\n")
        }

        return ComposedAgentScript(
            source = sb.toString(),
            sourceMap = ScriptSourceMap(segments),
        )
    }

    fun buildCodeShareAppendix(scripts: List<CachedCodeShareScript>): String {
        if (scripts.isEmpty()) return ""
        return composeWithCodeShare("", scripts).source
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

    private fun countLines(text: String): Int {
        if (text.isEmpty()) return 0
        var count = 1
        for (i in text.indices) {
            if (text[i] == '\n') count++
        }
        return count
    }

    private fun countNewlines(sb: StringBuilder): Int {
        var count = 0
        for (i in 0 until sb.length) {
            if (sb[i] == '\n') count++
        }
        return count
    }
}
