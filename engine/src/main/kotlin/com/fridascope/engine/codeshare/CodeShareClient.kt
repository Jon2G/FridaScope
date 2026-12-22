package com.fridascope.engine.codeshare

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * HTTPS client for Frida CodeShare (`https://codeshare.frida.re/`).
 *
 * Uses the official project JSON API (`/api/project/<owner>/<slug>/`) and
 * parses public `/browse` and `/search/?query=...` HTML pages cleanly with zero extra dependencies.
 */
class CodeShareClient(
    private val baseUrl: String = DEFAULT_BASE_URL,
    private val timeoutMs: Int = DEFAULT_TIMEOUT_MS,
    private val httpGet: (String) -> String = { url -> defaultHttpGet(url, timeoutMs) },
) {
    companion object {
        const val DEFAULT_BASE_URL = "https://codeshare.frida.re"
        const val DEFAULT_TIMEOUT_MS = 12_000
        const val MAX_SCRIPT_BYTES = 512 * 1024
        const val MAX_HTML_BYTES = 2 * 1024 * 1024

        private val VALID_SEGMENT_REGEX = Regex("""^[A-Za-z0-9._-]{1,64}$""")
        private val URL_SLUG_REGEX = Regex("""https?://codeshare\.frida\.re/@?([A-Za-z0-9._-]{1,64})/([A-Za-z0-9._-]{1,64})/?""")
        private val CLI_CODESHARE_REGEX = Regex("""--codeshare\s+@?([A-Za-z0-9._-]{1,64})/([A-Za-z0-9._-]{1,64})""")
        private val ARTICLE_REGEX = Regex("""<article>([\s\S]*?)</article>""", RegexOption.IGNORE_CASE)
        private val H2_LINK_REGEX = Regex(
            """<h2>\s*<a\s+href="(?:https?://codeshare\.frida\.re)?/@?([^/"]+)/([^/"]+)/?"[^>]*>([\s\S]*?)</a>\s*</h2>""",
            RegexOption.IGNORE_CASE,
        )
        private val LIKES_VIEWS_REGEX = Regex(
            """fa-thumbs-o-up[^>]*></i>\s*([^|<]+)\|\s*<i[^>]*fa-eye[^>]*></i>\s*([^<]+)""",
            RegexOption.IGNORE_CASE,
        )
        private val PARAGRAPH_REGEX = Regex("""<p>([\s\S]*?)</p>""", RegexOption.IGNORE_CASE)
        private val HTML_TAG_REGEX = Regex("""<[^>]+>""")

        private val json = Json { ignoreUnknownKeys = true }

        /**
         * Parses a CodeShare reference from any common user input format:
         * - `owner/slug`
         * - `@owner/slug`
         * - `https://codeshare.frida.re/@owner/slug/`
         * - `frida --codeshare owner/slug -f com.example.app`
         */
        fun parseSlug(raw: String): Pair<String, String>? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null

            URL_SLUG_REGEX.find(trimmed)?.let { m ->
                return validatePair(m.groupValues[1], m.groupValues[2])
            }
            CLI_CODESHARE_REGEX.find(trimmed)?.let { m ->
                return validatePair(m.groupValues[1], m.groupValues[2])
            }

            val cleaned = trimmed.removePrefix("@").trim('/')
            val parts = cleaned.split('/')
            if (parts.size != 2) return null
            return validatePair(parts[0], parts[1])
        }

        private fun validatePair(owner: String, slug: String): Pair<String, String>? {
            if (owner == "." || owner == ".." || slug == "." || slug == "..") return null
            if (!VALID_SEGMENT_REGEX.matches(owner) || !VALID_SEGMENT_REGEX.matches(slug)) {
                return null
            }
            return owner to slug
        }

        fun parseBrowseHtml(html: String): List<CodeShareSummary> {
            val results = ArrayList<CodeShareSummary>()
            val seen = HashSet<String>()
            for (match in ARTICLE_REGEX.findAll(html)) {
                val block = match.groupValues[1]
                val linkMatch = H2_LINK_REGEX.find(block) ?: continue
                val pair = validatePair(linkMatch.groupValues[1], linkMatch.groupValues[2]) ?: continue
                val (owner, slug) = pair
                val key = "$owner/$slug"
                if (!seen.add(key)) continue

                val title = decodeHtml(stripTags(linkMatch.groupValues[3])).ifBlank { slug }
                val statsMatch = LIKES_VIEWS_REGEX.find(block)
                val likes = statsMatch?.groupValues?.getOrNull(1)?.trim().orEmpty()
                val views = statsMatch?.groupValues?.getOrNull(2)?.trim().orEmpty()
                val desc = PARAGRAPH_REGEX.find(block)
                    ?.groupValues?.getOrNull(1)
                    ?.let { decodeHtml(stripTags(it)) }
                    .orEmpty()

                results.add(
                    CodeShareSummary(
                        owner = owner,
                        slug = slug,
                        title = title,
                        description = desc,
                        likes = likes,
                        views = views,
                    ),
                )
            }
            return results
        }

        private fun stripTags(raw: String): String =
            HTML_TAG_REGEX.replace(raw, " ").replace(Regex("\\s+"), " ").trim()

        private fun decodeHtml(text: String): String = text
            .replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&#x27;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&nbsp;", " ")

        private fun defaultHttpGet(urlStr: String, timeoutMs: Int): String {
            val parsedUrl = URL(urlStr)
            val protocol = parsedUrl.protocol.lowercase()
            val host = parsedUrl.host.lowercase()
            val isLoopback = host == "127.0.0.1" || host == "localhost"
            if (protocol != "https" && !(protocol == "http" && isLoopback)) {
                throw IllegalArgumentException("CodeShare client requires HTTPS (got $protocol://$host)")
            }
            val conn = (parsedUrl.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "FridaScope/0.3")
                setRequestProperty("Accept", "application/json, text/html;q=0.9")
            }
            try {
                val code = conn.responseCode
                val stream = if (code in 200..299) conn.inputStream else conn.errorStream
                val bytes = stream?.use { input ->
                    val out = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(8192)
                    var total = 0
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        if (total > MAX_HTML_BYTES) {
                            throw IOException("CodeShare response exceeded $MAX_HTML_BYTES bytes")
                        }
                        out.write(buf, 0, n)
                    }
                    out.toByteArray()
                } ?: ByteArray(0)
                val body = String(bytes, Charsets.UTF_8)
                if (code !in 200..299) {
                    throw IOException("CodeShare HTTP $code for $urlStr")
                }
                return body
            } finally {
                conn.disconnect()
            }
        }
    }

    @Serializable
    private data class ProjectApiResponse(
        val id: String = "",
        @SerialName("project_name")
        val projectName: String = "",
        val description: String = "",
        @SerialName("frida_version")
        val fridaVersion: JsonElement? = null,
        val likes: JsonElement? = null,
        val source: String = "",
    )

    private fun extractStringOrFirst(element: JsonElement?): String = when (element) {
        is JsonPrimitive -> element.contentOrNull?.trim().orEmpty()
        is JsonArray -> element
            .firstOrNull { it is JsonPrimitive && !it.contentOrNull.isNullOrBlank() }
            ?.let { (it as JsonPrimitive).contentOrNull?.trim().orEmpty() }
            .orEmpty()
        else -> ""
    }

    fun fetchProject(rawSlug: String): Result<CachedCodeShareScript> = runCatching {
        val pair = parseSlug(rawSlug)
            ?: throw IllegalArgumentException("Invalid CodeShare slug '$rawSlug' (expected owner/project)")
        fetchProject(pair.first, pair.second).getOrThrow()
    }

    fun fetchProject(owner: String, slug: String): Result<CachedCodeShareScript> = runCatching {
        val pair = validatePair(owner, slug)
            ?: throw IllegalArgumentException("Invalid CodeShare slug '$owner/$slug'")
        val cleanBase = baseUrl.trimEnd('/')
        val url = "$cleanBase/api/project/${pair.first}/${pair.second}/"
        val rawJson = httpGet(url)
        val parsed = json.decodeFromString<ProjectApiResponse>(rawJson)
        require(parsed.source.isNotBlank()) {
            "CodeShare project ${pair.first}/${pair.second} returned empty script source"
        }
        require(parsed.source.toByteArray(Charsets.UTF_8).size <= MAX_SCRIPT_BYTES) {
            "CodeShare script ${pair.first}/${pair.second} exceeds $MAX_SCRIPT_BYTES bytes limit"
        }
        val nowIso = DateTimeFormatter.ISO_OFFSET_DATE_TIME.format(Instant.now().atOffset(ZoneOffset.UTC))
        CachedCodeShareScript(
            owner = pair.first,
            slug = pair.second,
            projectId = parsed.id,
            projectName = parsed.projectName.ifBlank { pair.second },
            description = parsed.description.trim(),
            fridaVersion = extractStringOrFirst(parsed.fridaVersion),
            likes = extractStringOrFirst(parsed.likes),
            source = parsed.source,
            fetchedAtIso = nowIso,
            enabled = false,
        )
    }

    fun search(query: String): Result<List<CodeShareSummary>> = runCatching {
        val trimmed = query.trim()
        if (trimmed.isEmpty() || trimmed.equals("popular", ignoreCase = true)) {
            return browsePopular(page = 1)
        }
        val cleanBase = baseUrl.trimEnd('/')
        val encoded = URLEncoder.encode(trimmed, "UTF-8")
        val html = httpGet("$cleanBase/search/?query=$encoded")
        parseBrowseHtml(html)
    }

    fun browsePopular(page: Int = 1): Result<List<CodeShareSummary>> = runCatching {
        val safePage = page.coerceIn(1, 50)
        val cleanBase = baseUrl.trimEnd('/')
        val suffix = if (safePage == 1) "/browse" else "/browse?page=$safePage"
        val html = httpGet("$cleanBase$suffix")
        parseBrowseHtml(html)
    }
}
