package com.fridascope.engine.proxy

import com.fridascope.engine.persistence.PayloadLimits
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.net.URI
import java.util.Locale
import java.util.zip.GZIPInputStream

data class HttpRequestHead(
    val method: String,
    val target: String,
    val version: String,
    val headers: List<Pair<String, String>>,
)

data class HttpResponseHead(
    val version: String,
    val statusCode: Int,
    val statusMessage: String,
    val headers: List<Pair<String, String>>,
)

data class ProxyHttpExchange(
    val exchangeId: String,
    val scheme: String,
    val method: String,
    val url: String,
    val host: String,
    val port: Int,
    val pathAndQuery: String,
    val statusCode: Int,
    val statusMessage: String,
    val startedAtEpochMs: Long,
    val durationMs: Long,
    val requestHeaders: List<Pair<String, String>>,
    val responseHeaders: List<Pair<String, String>>,
    val requestContentType: String,
    val responseContentType: String,
    val requestBodyBytes: Long,
    val responseBodyBytes: Long,
    val requestBodyCaptured: ByteArray,
    val responseBodyCaptured: ByteArray,
    val correlationId: String? = null,
    val error: String? = null,
) {
    val reasonPhrase: String get() = statusMessage
    val path: String get() = pathAndQuery
    val bytesOut: Long get() = requestBodyBytes
    val bytesIn: Long get() = responseBodyBytes

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ProxyHttpExchange) return false
        return exchangeId == other.exchangeId &&
            scheme == other.scheme &&
            method == other.method &&
            url == other.url &&
            host == other.host &&
            port == other.port &&
            pathAndQuery == other.pathAndQuery &&
            statusCode == other.statusCode &&
            statusMessage == other.statusMessage &&
            startedAtEpochMs == other.startedAtEpochMs &&
            durationMs == other.durationMs &&
            requestHeaders == other.requestHeaders &&
            responseHeaders == other.responseHeaders &&
            requestContentType == other.requestContentType &&
            responseContentType == other.responseContentType &&
            requestBodyBytes == other.requestBodyBytes &&
            responseBodyBytes == other.responseBodyBytes &&
            requestBodyCaptured.contentEquals(other.requestBodyCaptured) &&
            responseBodyCaptured.contentEquals(other.responseBodyCaptured) &&
            correlationId == other.correlationId &&
            error == other.error
    }

    override fun hashCode(): Int {
        var result = exchangeId.hashCode()
        result = 31 * result + scheme.hashCode()
        result = 31 * result + method.hashCode()
        result = 31 * result + url.hashCode()
        result = 31 * result + host.hashCode()
        result = 31 * result + port
        result = 31 * result + pathAndQuery.hashCode()
        result = 31 * result + statusCode
        result = 31 * result + statusMessage.hashCode()
        result = 31 * result + startedAtEpochMs.hashCode()
        result = 31 * result + durationMs.hashCode()
        result = 31 * result + requestHeaders.hashCode()
        result = 31 * result + responseHeaders.hashCode()
        result = 31 * result + requestContentType.hashCode()
        result = 31 * result + responseContentType.hashCode()
        result = 31 * result + requestBodyBytes.hashCode()
        result = 31 * result + responseBodyBytes.hashCode()
        result = 31 * result + requestBodyCaptured.contentHashCode()
        result = 31 * result + responseBodyCaptured.contentHashCode()
        result = 31 * result + (correlationId?.hashCode() ?: 0)
        result = 31 * result + (error?.hashCode() ?: 0)
        return result
    }
}

enum class BodyFraming {
    NONE,
    CONTENT_LENGTH,
    CHUNKED,
    CLOSE_DELIMITED,
}

data class StreamedBodyResult(
    val totalPayloadBytes: Long,
    val capturedBytes: ByteArray,
    val keepAliveSafe: Boolean,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is StreamedBodyResult) return false
        return totalPayloadBytes == other.totalPayloadBytes &&
            capturedBytes.contentEquals(other.capturedBytes) &&
            keepAliveSafe == other.keepAliveSafe
    }

    override fun hashCode(): Int {
        var result = totalPayloadBytes.hashCode()
        result = 31 * result + capturedBytes.contentHashCode()
        result = 31 * result + keepAliveSafe.hashCode()
        return result
    }
}

data class ParsedHttpTarget(
    val scheme: String,
    val host: String,
    val port: Int,
    val pathAndQuery: String,
    val canonicalUrl: String,
)

data class DecodedBodyText(
    val text: String,
    val isBinaryOrSummary: Boolean,
)

/**
 * Byte-exact HTTP/1.0 and HTTP/1.1 wire parser, framing relayer, and preview decoder.
 */
object HttpWireCodec {
    const val MAX_HEADER_LINE_BYTES: Int = 16 * 1024
    const val MAX_HEADER_BLOCK_BYTES: Int = 64 * 1024
    const val MAX_HEADERS: Int = 256
    const val DEFAULT_MAX_CAPTURE_BYTES: Int = PayloadLimits.FULL_BODY_MAX_CHARS
    private const val STREAM_BUFFER_SIZE: Int = 8 * 1024
    private const val MAX_LEADING_EMPTY_LINES: Int = 8

    private val STATUS_LINE_REGEX = Regex("""^(HTTP/1\.[01])\s+(\d{3})(?:\s+(.*))?$""")
    private val REQUEST_LINE_REGEX = Regex("""^([!#$%&'*+\-.^_`|~0-9A-Za-z]+)\s+(\S+)\s+(HTTP/1\.[01])$""")

    /**
     * Reads a single CRLF (or LF) terminated ASCII/ISO-8859-1 line directly from [input]
     * without consuming any bytes past the line terminator.
     *
     * Returns `null` on clean EOF before any bytes were read.
     */
    @Throws(IOException::class)
    fun readLineAscii(
        input: InputStream,
        maxBytes: Int = MAX_HEADER_LINE_BYTES,
    ): String? {
        val out = ByteArrayOutputStream(128)
        var readAny = false
        while (true) {
            val b = input.read()
            if (b == -1) {
                if (!readAny) return null
                break
            }
            readAny = true
            if (b == '\n'.code) {
                break
            }
            if (out.size() >= maxBytes) {
                throw IOException("HTTP header line exceeds limit ($maxBytes bytes)")
            }
            out.write(b)
        }
        val bytes = out.toByteArray()
        val effectiveLen = if (bytes.isNotEmpty() && bytes[bytes.lastIndex] == '\r'.code.toByte()) {
            bytes.size - 1
        } else {
            bytes.size
        }
        return String(bytes, 0, effectiveLen, Charsets.ISO_8859_1)
    }

    @Throws(IOException::class)
    fun readRequestHead(input: InputStream): HttpRequestHead? {
        var requestLine: String? = null
        var leadingEmpty = 0
        while (true) {
            val line = readLineAscii(input) ?: return null
            if (line.isEmpty()) {
                leadingEmpty += 1
                if (leadingEmpty > MAX_LEADING_EMPTY_LINES) {
                    throw IOException("Too many leading blank lines before HTTP request line")
                }
                continue
            }
            requestLine = line
            break
        }

        val match = REQUEST_LINE_REGEX.matchEntire(requestLine!!)
            ?: throw IOException("Malformed HTTP request line: $requestLine")
        val method = match.groupValues[1]
        val target = match.groupValues[2]
        val version = match.groupValues[3]
        val headers = readHeaders(input, initialBytes = requestLine.length + 2)
        return HttpRequestHead(
            method = method,
            target = target,
            version = version,
            headers = headers,
        )
    }

    @Throws(IOException::class)
    fun readResponseHead(input: InputStream): HttpResponseHead? {
        val statusLine = readLineAscii(input) ?: return null
        val match = STATUS_LINE_REGEX.matchEntire(statusLine.trimEnd())
            ?: throw IOException("Malformed HTTP status line: $statusLine")
        val version = match.groupValues[1]
        val code = match.groupValues[2].toIntOrNull()
            ?: throw IOException("Invalid HTTP status code in line: $statusLine")
        if (code !in 100..599) {
            throw IOException("Out-of-range HTTP status code: $code")
        }
        val message = match.groupValues[3].trim()
        val headers = readHeaders(input, initialBytes = statusLine.length + 2)
        return HttpResponseHead(
            version = version,
            statusCode = code,
            statusMessage = message,
            headers = headers,
        )
    }

    @Throws(IOException::class)
    private fun readHeaders(input: InputStream, initialBytes: Int): List<Pair<String, String>> {
        val headers = ArrayList<Pair<String, String>>(16)
        var totalBytes = initialBytes
        while (true) {
            val line = readLineAscii(input)
                ?: throw EOFException("Unexpected EOF while reading HTTP headers")
            totalBytes += line.length + 2
            if (totalBytes > MAX_HEADER_BLOCK_BYTES) {
                throw IOException("HTTP header block exceeds limit ($MAX_HEADER_BLOCK_BYTES bytes)")
            }
            if (line.isEmpty()) break
            if (headers.size >= MAX_HEADERS) {
                throw IOException("HTTP header count exceeds limit ($MAX_HEADERS)")
            }
            val colon = line.indexOf(':')
            if (colon <= 0) {
                throw IOException("Malformed HTTP header line: $line")
            }
            val name = line.substring(0, colon).trim()
            val value = line.substring(colon + 1).trim()
            if (name.isEmpty()) {
                throw IOException("Empty HTTP header name")
            }
            headers.add(name to value)
        }
        return headers
    }

    @Throws(IOException::class)
    fun writeRequestHead(output: OutputStream, head: HttpRequestHead) {
        val sb = StringBuilder(256)
        sb.append(head.method).append(' ').append(head.target).append(' ').append(head.version).append("\r\n")
        for ((name, value) in head.headers) {
            sb.append(name).append(": ").append(value).append("\r\n")
        }
        sb.append("\r\n")
        output.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        output.flush()
    }

    @Throws(IOException::class)
    fun writeResponseHead(output: OutputStream, head: HttpResponseHead) {
        val sb = StringBuilder(256)
        sb.append(head.version).append(' ').append(head.statusCode)
        if (head.statusMessage.isNotEmpty()) {
            sb.append(' ').append(head.statusMessage)
        }
        sb.append("\r\n")
        for ((name, value) in head.headers) {
            sb.append(name).append(": ").append(value).append("\r\n")
        }
        sb.append("\r\n")
        output.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
        output.flush()
    }

    fun firstHeader(headers: List<Pair<String, String>>, name: String): String? =
        headers.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second

    fun allHeaders(headers: List<Pair<String, String>>, name: String): List<String> =
        headers.filter { it.first.equals(name, ignoreCase = true) }.map { it.second }

    fun hasExpect100Continue(head: HttpRequestHead): Boolean =
        allHeaders(head.headers, "Expect").any { value ->
            value.split(',').any { it.trim().equals("100-continue", ignoreCase = true) }
        }

    /**
     * Strips proxy-specific hop-by-hop headers (`Proxy-Connection`, `Proxy-Authorization`,
     * `Proxy-Authenticate`) while preserving standard headers including `Connection`/`Upgrade`.
     */
    fun stripProxyHopHeaders(headers: List<Pair<String, String>>): List<Pair<String, String>> {
        val out = ArrayList<Pair<String, String>>(headers.size)
        for ((name, value) in headers) {
            if (name.equals("Proxy-Connection", ignoreCase = true) ||
                name.equals("Proxy-Authorization", ignoreCase = true) ||
                name.equals("Proxy-Authenticate", ignoreCase = true)
            ) {
                continue
            }
            out.add(name to value)
        }
        return out
    }

    /**
     * Ensures a `Host` header exists for upstream forwarding (adding it when an HTTP/1.0
     * absolute-URI client omitted it).
     */
    fun ensureHostHeader(
        headers: List<Pair<String, String>>,
        host: String,
        port: Int,
        scheme: String,
    ): List<Pair<String, String>> {
        if (firstHeader(headers, "Host") != null) return headers
        val hostValue = formatHostHeaderValue(host, port, scheme)
        val out = ArrayList<Pair<String, String>>(headers.size + 1)
        out.add("Host" to hostValue)
        out.addAll(headers)
        return out
    }

    fun formatHostHeaderValue(host: String, port: Int, scheme: String): String {
        val formattedHost = if (':' in host && !host.startsWith("[")) "[$host]" else host
        val isDefaultPort = (scheme.equals("http", ignoreCase = true) && port == 80) ||
            (scheme.equals("https", ignoreCase = true) && port == 443)
        return if (isDefaultPort) formattedHost else "$formattedHost:$port"
    }

    fun buildCanonicalUrl(scheme: String, host: String, port: Int, pathAndQuery: String): String {
        val normalizedScheme = scheme.lowercase(Locale.US)
        val hostPart = formatHostHeaderValue(host, port, normalizedScheme)
        val normalizedPath = when {
            pathAndQuery.isEmpty() -> "/"
            pathAndQuery == "*" -> "*"
            pathAndQuery.startsWith("/") -> pathAndQuery
            else -> "/$pathAndQuery"
        }
        return if (normalizedPath == "*") {
            "$normalizedScheme://$hostPart"
        } else {
            "$normalizedScheme://$hostPart$normalizedPath"
        }
    }

    /**
     * Parses `host[:port]` authority used in `CONNECT` targets and `Host` headers.
     * Supports IPv6 bracket notation (e.g. `[::1]:8443`).
     */
    @Throws(IOException::class)
    fun parseAuthority(authority: String, defaultPort: Int): Pair<String, Int> {
        val trimmed = authority.trim()
        if (trimmed.isEmpty()) {
            throw IOException("Empty HTTP authority")
        }
        val host: String
        val port: Int
        if (trimmed.startsWith("[")) {
            val closeBracket = trimmed.indexOf(']')
            if (closeBracket <= 1) {
                throw IOException("Malformed IPv6 authority: $trimmed")
            }
            host = trimmed.substring(1, closeBracket)
            val rest = trimmed.substring(closeBracket + 1)
            port = when {
                rest.isEmpty() -> defaultPort
                rest.startsWith(":") -> parsePort(rest.substring(1), trimmed)
                else -> throw IOException("Malformed IPv6 authority suffix: $trimmed")
            }
        } else {
            val lastColon = trimmed.lastIndexOf(':')
            if (lastColon > 0 && trimmed.indexOf(':') == lastColon) {
                host = trimmed.substring(0, lastColon)
                port = parsePort(trimmed.substring(lastColon + 1), trimmed)
            } else if (lastColon >= 0) {
                // Unbracketed IPv6 literal without port
                host = trimmed
                port = defaultPort
            } else {
                host = trimmed
                port = defaultPort
            }
        }
        if (host.isBlank() || host.any { it.isWhitespace() }) {
            throw IOException("Invalid host in authority: $trimmed")
        }
        return host to port
    }

    @Throws(IOException::class)
    private fun parsePort(portStr: String, context: String): Int {
        val parsed = portStr.toIntOrNull()
            ?: throw IOException("Invalid port in authority: $context")
        if (parsed !in 1..65535) {
            throw IOException("Port out of range ($parsed) in authority: $context")
        }
        return parsed
    }

    /**
     * Parses a plain HTTP proxy request target (absolute-form `http://host:port/path?q`
     * or origin-form `/path?q` with `Host` header).
     *
     * Tolerates real-world unescaped characters (e.g. `|`, `[`, `]`) in query strings by
     * falling back to RFC-compliant `scheme://authority/path?query` splitting when `URI(...)`
     * rejects the raw target.
     */
    @Throws(IOException::class)
    fun parsePlainHttpTarget(head: HttpRequestHead): ParsedHttpTarget {
        val target = head.target.trim()
        if (target.startsWith("http://", ignoreCase = true) ||
            target.startsWith("https://", ignoreCase = true)
        ) {
            return parseAbsoluteUrlParts(target)
        }

        val hostHeader = firstHeader(head.headers, "Host")
            ?: throw IOException("Missing Host header on origin-form HTTP request: $target")
        val (host, port) = parseAuthority(hostHeader, defaultPort = 80)
        val pathAndQuery = when {
            target.isEmpty() -> "/"
            target == "*" -> "*"
            target.startsWith("/") -> target
            else -> "/$target"
        }
        return ParsedHttpTarget(
            scheme = "http",
            host = host,
            port = port,
            pathAndQuery = pathAndQuery,
            canonicalUrl = buildCanonicalUrl("http", host, port, pathAndQuery),
        )
    }

    @Throws(IOException::class)
    internal fun parseAbsoluteUrlParts(rawUrl: String): ParsedHttpTarget {
        val target = rawUrl.trim()
        val uriResult = runCatching { URI(target) }.getOrNull()
        if (uriResult != null && !uriResult.scheme.isNullOrBlank() && !uriResult.rawAuthority.isNullOrBlank()) {
            val scheme = uriResult.scheme.lowercase(Locale.US)
            val defaultPort = if (scheme == "https") 443 else 80
            val hostPortAuthority = uriResult.rawAuthority.substringAfterLast('@')
            val (host, port) = parseAuthority(hostPortAuthority, defaultPort)
            val rawPath = uriResult.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
            val rawQuery = uriResult.rawQuery
            val pathAndQuery = if (rawQuery != null) "$rawPath?$rawQuery" else rawPath
            return ParsedHttpTarget(
                scheme = scheme,
                host = host,
                port = port,
                pathAndQuery = pathAndQuery,
                canonicalUrl = buildCanonicalUrl(scheme, host, port, pathAndQuery),
            )
        }

        // Manual fallback for absolute URLs containing unescaped query/path characters (e.g. `|`, `[`, `]`).
        val schemeSep = target.indexOf("://")
        if (schemeSep <= 0) {
            throw IOException("Malformed absolute HTTP URI: $target")
        }
        val scheme = target.substring(0, schemeSep).lowercase(Locale.US)
        if (scheme != "http" && scheme != "https") {
            throw IOException("Unsupported HTTP URI scheme '$scheme' in: $target")
        }
        val defaultPort = if (scheme == "https") 443 else 80
        val withoutFragment = target.substring(schemeSep + 3).substringBefore('#')
        val slashIdx = withoutFragment.indexOf('/')
        val queryIdx = withoutFragment.indexOf('?')
        val delimIdx = when {
            slashIdx >= 0 && queryIdx >= 0 -> minOf(slashIdx, queryIdx)
            slashIdx >= 0 -> slashIdx
            queryIdx >= 0 -> queryIdx
            else -> -1
        }
        val rawAuthority = if (delimIdx >= 0) withoutFragment.substring(0, delimIdx) else withoutFragment
        if (rawAuthority.isEmpty()) {
            throw IOException("Missing authority in absolute HTTP URI: $target")
        }
        val hostPortAuthority = rawAuthority.substringAfterLast('@')
        val (host, port) = parseAuthority(hostPortAuthority, defaultPort)
        val pathAndQuery = when {
            delimIdx < 0 -> "/"
            withoutFragment[delimIdx] == '?' -> "/${withoutFragment.substring(delimIdx)}"
            else -> withoutFragment.substring(delimIdx).ifEmpty { "/" }
        }
        return ParsedHttpTarget(
            scheme = scheme,
            host = host,
            port = port,
            pathAndQuery = pathAndQuery,
            canonicalUrl = buildCanonicalUrl(scheme, host, port, pathAndQuery),
        )
    }

    @Throws(IOException::class)
    fun determineRequestFraming(head: HttpRequestHead): Pair<BodyFraming, Long> {
        val transferEncodings = allHeaders(head.headers, "Transfer-Encoding")
        if (transferEncodings.any { hasToken(it, "chunked") }) {
            return BodyFraming.CHUNKED to -1L
        }
        val contentLengths = parseContentLengths(head.headers)
        if (contentLengths != null) {
            return if (contentLengths == 0L) {
                BodyFraming.NONE to 0L
            } else {
                BodyFraming.CONTENT_LENGTH to contentLengths
            }
        }
        return BodyFraming.NONE to 0L
    }

    @Throws(IOException::class)
    fun determineResponseFraming(requestMethod: String, head: HttpResponseHead): Pair<BodyFraming, Long> {
        if (requestMethod.equals("HEAD", ignoreCase = true) ||
            head.statusCode in 100..199 ||
            head.statusCode == 204 ||
            head.statusCode == 304
        ) {
            return BodyFraming.NONE to 0L
        }
        val transferEncodings = allHeaders(head.headers, "Transfer-Encoding")
        if (transferEncodings.any { hasToken(it, "chunked") }) {
            return BodyFraming.CHUNKED to -1L
        }
        val contentLength = parseContentLengths(head.headers)
        if (contentLength != null) {
            return if (contentLength == 0L) {
                BodyFraming.NONE to 0L
            } else {
                BodyFraming.CONTENT_LENGTH to contentLength
            }
        }
        return BodyFraming.CLOSE_DELIMITED to -1L
    }

    @Throws(IOException::class)
    private fun parseContentLengths(headers: List<Pair<String, String>>): Long? {
        val values = allHeaders(headers, "Content-Length")
            .flatMap { it.split(',') }
            .map { it.trim() }
            .filter { it.isNotEmpty() }
        if (values.isEmpty()) return null
        var resolved: Long? = null
        for (raw in values) {
            val parsed = raw.toLongOrNull()
                ?: throw IOException("Invalid Content-Length header: $raw")
            if (parsed < 0L) {
                throw IOException("Negative Content-Length header: $raw")
            }
            if (resolved != null && resolved != parsed) {
                throw IOException("Conflicting Content-Length headers: $resolved vs $parsed")
            }
            resolved = parsed
        }
        return resolved
    }

    fun hasToken(headerValue: String, token: String): Boolean =
        headerValue.split(',').any { it.trim().equals(token, ignoreCase = true) }

    fun shouldCloseAfterExchange(
        requestHead: HttpRequestHead,
        responseHead: HttpResponseHead,
        bodyKeepAliveSafe: Boolean,
    ): Boolean {
        if (!bodyKeepAliveSafe) return true
        val reqConn = allHeaders(requestHead.headers, "Connection")
        val proxyConn = allHeaders(requestHead.headers, "Proxy-Connection")
        val resConn = allHeaders(responseHead.headers, "Connection")

        if (reqConn.any { hasToken(it, "close") } || resConn.any { hasToken(it, "close") }) {
            return true
        }
        if (requestHead.version == "HTTP/1.0") {
            val clientRequestedKeepAlive = reqConn.any { hasToken(it, "keep-alive") } ||
                proxyConn.any { hasToken(it, "keep-alive") }
            if (!clientRequestedKeepAlive) return true
        }
        if (responseHead.version == "HTTP/1.0") {
            val serverGrantedKeepAlive = resConn.any { hasToken(it, "keep-alive") }
            if (!serverGrantedKeepAlive) return true
        }
        return false
    }

    @Throws(IOException::class)
    fun relayBody(
        framing: BodyFraming,
        contentLength: Long,
        input: InputStream,
        output: OutputStream,
        maxCaptureBytes: Int = DEFAULT_MAX_CAPTURE_BYTES,
    ): StreamedBodyResult = when (framing) {
        BodyFraming.NONE -> StreamedBodyResult(0L, ByteArray(0), keepAliveSafe = true)
        BodyFraming.CONTENT_LENGTH -> relayFixedLengthBody(input, output, contentLength, maxCaptureBytes)
        BodyFraming.CHUNKED -> relayChunkedBody(input, output, maxCaptureBytes)
        BodyFraming.CLOSE_DELIMITED -> relayCloseDelimitedBody(input, output, maxCaptureBytes)
    }

    @Throws(IOException::class)
    fun relayFixedLengthBody(
        input: InputStream,
        output: OutputStream,
        length: Long,
        maxCaptureBytes: Int = DEFAULT_MAX_CAPTURE_BYTES,
    ): StreamedBodyResult {
        if (length <= 0L) {
            return StreamedBodyResult(0L, ByteArray(0), keepAliveSafe = true)
        }
        val captureLimit = maxCaptureBytes.coerceAtLeast(0)
        val captured = ByteArrayOutputStream(minOf(length, captureLimit.toLong()).toInt().coerceAtMost(8192))
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        var remaining = length
        var total = 0L

        while (remaining > 0L) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val n = input.read(buffer, 0, toRead)
            if (n == -1) {
                throw EOFException("Premature EOF reading HTTP body ($total/$length bytes)")
            }
            output.write(buffer, 0, n)
            total += n
            remaining -= n
            if (captured.size() < captureLimit) {
                val capTake = minOf(n, captureLimit - captured.size())
                captured.write(buffer, 0, capTake)
            }
        }
        output.flush()
        return StreamedBodyResult(
            totalPayloadBytes = total,
            capturedBytes = captured.toByteArray(),
            keepAliveSafe = true,
        )
    }

    /**
     * Relays an HTTP/1.1 `Transfer-Encoding: chunked` body byte-for-byte on the wire
     * while stripping optional `;chunk-ext` parameters when parsing chunk sizes and
     * reading/forwarding all trailer lines through the terminating empty line.
     */
    @Throws(IOException::class)
    fun relayChunkedBody(
        input: InputStream,
        output: OutputStream,
        maxCaptureBytes: Int = DEFAULT_MAX_CAPTURE_BYTES,
    ): StreamedBodyResult {
        val captureLimit = maxCaptureBytes.coerceAtLeast(0)
        val captured = ByteArrayOutputStream(minOf(captureLimit, 4096))
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        var totalPayload = 0L

        while (true) {
            val chunkSizeLine = readLineAscii(input)
                ?: throw EOFException("Unexpected EOF reading chunk-size line")
            // Forward exact chunk-size line (including any ;chunk-ext) to peer.
            output.write(chunkSizeLine.toByteArray(Charsets.ISO_8859_1))
            output.write(CRLF_BYTES)

            val sizeToken = chunkSizeLine.substringBefore(';').trim()
            if (sizeToken.isEmpty()) {
                throw IOException("Empty chunk size in chunked stream")
            }
            val chunkSize = sizeToken.toLongOrNull(16)
                ?: throw IOException("Invalid hex chunk size: '$chunkSizeLine'")
            if (chunkSize < 0L) {
                throw IOException("Negative chunk size: $chunkSize")
            }

            if (chunkSize == 0L) {
                // Read and forward optional trailer headers through terminating empty CRLF line.
                var trailerCount = 0
                while (true) {
                    val trailerLine = readLineAscii(input)
                        ?: throw EOFException("Unexpected EOF reading chunk trailers")
                    output.write(trailerLine.toByteArray(Charsets.ISO_8859_1))
                    output.write(CRLF_BYTES)
                    if (trailerLine.isEmpty()) {
                        break
                    }
                    trailerCount += 1
                    if (trailerCount > MAX_HEADERS) {
                        throw IOException("Chunk trailer count exceeds limit ($MAX_HEADERS)")
                    }
                }
                output.flush()
                return StreamedBodyResult(
                    totalPayloadBytes = totalPayload,
                    capturedBytes = captured.toByteArray(),
                    keepAliveSafe = true,
                )
            }

            var remaining = chunkSize
            while (remaining > 0L) {
                val toRead = minOf(remaining, buffer.size.toLong()).toInt()
                val n = input.read(buffer, 0, toRead)
                if (n == -1) {
                    throw EOFException("Premature EOF inside chunk data ($remaining bytes remaining)")
                }
                output.write(buffer, 0, n)
                totalPayload += n
                remaining -= n
                if (captured.size() < captureLimit) {
                    val capTake = minOf(n, captureLimit - captured.size())
                    captured.write(buffer, 0, capTake)
                }
            }

            // Read chunk-terminating CRLF
            val terminator = readLineAscii(input)
                ?: throw EOFException("Unexpected EOF expecting chunk terminator CRLF")
            if (terminator.isNotEmpty()) {
                throw IOException("Expected empty CRLF after chunk payload, got: '$terminator'")
            }
            output.write(CRLF_BYTES)
            output.flush()
        }
    }

    @Throws(IOException::class)
    fun relayCloseDelimitedBody(
        input: InputStream,
        output: OutputStream,
        maxCaptureBytes: Int = DEFAULT_MAX_CAPTURE_BYTES,
    ): StreamedBodyResult {
        val captureLimit = maxCaptureBytes.coerceAtLeast(0)
        val captured = ByteArrayOutputStream(minOf(captureLimit, 4096))
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        var total = 0L

        while (true) {
            val n = input.read(buffer)
            if (n == -1) break
            output.write(buffer, 0, n)
            total += n
            if (captured.size() < captureLimit) {
                val capTake = minOf(n, captureLimit - captured.size())
                captured.write(buffer, 0, capTake)
            }
        }
        output.flush()
        return StreamedBodyResult(
            totalPayloadBytes = total,
            capturedBytes = captured.toByteArray(),
            keepAliveSafe = false,
        )
    }

    /**
     * Transitions an upgraded `101 Switching Protocols` connection into a raw bidirectional
     * byte tunnel until both peers finish or either socket closes.
     */
    fun pipeBidirectional(
        socketA: Socket,
        inA: InputStream,
        outA: OutputStream,
        socketB: Socket,
        inB: InputStream,
        outB: OutputStream,
    ) {
        // Long-lived upgraded tunnels (e.g., WebSockets) must not inherit the short HTTP keep-alive read timeout.
        runCatching { socketA.soTimeout = 0 }
        runCatching { socketB.soTimeout = 0 }

        val bToA = Thread({
            pumpStream(inB, outA, socketA)
        }, "fridascope-proxy-pipe").apply {
            isDaemon = true
            start()
        }
        try {
            pumpStream(inA, outB, socketB)
        } finally {
            runCatching { bToA.join(5_000L) }
        }
    }

    private fun pumpStream(input: InputStream, output: OutputStream, outputSocket: Socket) {
        val buf = ByteArray(STREAM_BUFFER_SIZE)
        try {
            while (true) {
                val n = input.read(buf)
                if (n == -1) break
                output.write(buf, 0, n)
                output.flush()
            }
        } catch (_: IOException) {
            // Peer closed or reset during upgraded tunnel; exit cleanly.
        } finally {
            try {
                if (!outputSocket.isClosed && !outputSocket.isOutputShutdown) {
                    outputSocket.shutdownOutput()
                }
            } catch (_: UnsupportedOperationException) {
                // SSLSocket on TLS 1.2 / Conscrypt does not support half-close shutdownOutput();
                // close the socket cleanly so the peer receives close_notify instead of hanging.
                runCatching { outputSocket.close() }
            } catch (_: IOException) {
                // Already closed/reset.
            }
        }
    }

    fun formatHeadersBlock(headers: List<Pair<String, String>>): String {
        if (headers.isEmpty()) return ""
        val sb = StringBuilder(headers.size * 32)
        for (i in headers.indices) {
            if (i > 0) sb.append('\n')
            sb.append(headers[i].first).append(": ").append(headers[i].second)
        }
        return sb.toString()
    }

    /**
     * Decodes captured body bytes for trace inspection, with bounded gzip gunzipping
     * (never exceeding [maxDecodedBytes]) and binary content summarization.
     */
    fun decodeCapturedBodyText(
        capturedBytes: ByteArray,
        contentEncoding: String,
        contentType: String,
        totalBytes: Long,
        maxDecodedBytes: Int = PayloadLimits.FULL_BODY_MAX_CHARS,
    ): DecodedBodyText {
        if (capturedBytes.isEmpty()) {
            return DecodedBodyText("", isBinaryOrSummary = false)
        }
        val encodingLower = contentEncoding.trim().lowercase(Locale.US)
        val rawBytes: ByteArray = if (encodingLower == "gzip" || encodingLower == "x-gzip") {
            tryGunzipBounded(capturedBytes, maxDecodedBytes)
                ?: return DecodedBodyText(
                    text = "<compressed: gzip, $totalBytes bytes>",
                    isBinaryOrSummary = true,
                )
        } else if (encodingLower.isNotEmpty() && encodingLower != "identity") {
            return DecodedBodyText(
                text = "<compressed: $encodingLower, $totalBytes bytes>",
                isBinaryOrSummary = true,
            )
        } else {
            capturedBytes
        }

        if (isBinaryContent(contentType, rawBytes)) {
            val ctLabel = contentType.substringBefore(';').trim().ifEmpty { "application/octet-stream" }
            return DecodedBodyText(
                text = "<binary: $ctLabel, $totalBytes bytes>",
                isBinaryOrSummary = true,
            )
        }
        return DecodedBodyText(
            text = String(rawBytes, Charsets.UTF_8),
            isBinaryOrSummary = false,
        )
    }

    private fun tryGunzipBounded(compressed: ByteArray, maxDecodedBytes: Int): ByteArray? {
        return runCatching {
            val out = ByteArrayOutputStream(minOf(compressed.size * 2, maxDecodedBytes))
            val buf = ByteArray(4096)
            GZIPInputStream(ByteArrayInputStream(compressed)).use { gis ->
                while (out.size() < maxDecodedBytes) {
                    val toRead = minOf(buf.size, maxDecodedBytes - out.size())
                    val n = gis.read(buf, 0, toRead)
                    if (n == -1) break
                    out.write(buf, 0, n)
                }
            }
            out.toByteArray()
        }.getOrNull()
    }

    private fun isBinaryContent(contentType: String, sample: ByteArray): Boolean {
        val ct = contentType.substringBefore(';').trim().lowercase(Locale.US)
        if (ct.startsWith("image/") ||
            ct.startsWith("audio/") ||
            ct.startsWith("video/") ||
            ct.startsWith("font/") ||
            ct == "application/octet-stream" ||
            ct == "application/pdf" ||
            ct == "application/zip" ||
            ct == "application/gzip" ||
            ct == "application/protobuf" ||
            ct == "application/x-protobuf" ||
            ct == "application/grpc"
        ) {
            return true
        }
        if (ct.startsWith("text/") ||
            ct.contains("json") ||
            ct.contains("xml") ||
            ct.contains("javascript") ||
            ct == "application/x-www-form-urlencoded"
        ) {
            return false
        }
        val inspectLen = minOf(sample.size, 512)
        if (inspectLen == 0) return false
        var controlCount = 0
        for (i in 0 until inspectLen) {
            val b = sample[i].toInt() and 0xFF
            if (b == 0) return true
            if (b < 0x09 || (b in 0x0E..0x1F)) {
                controlCount += 1
            }
        }
        return controlCount * 10 > inspectLen
    }

    private val CRLF_BYTES = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte())
}
