package com.fridascope.fixture

import java.io.ByteArrayOutputStream
import java.io.OutputStream
import java.net.HttpURLConnection
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.net.URLEncoder
import java.util.UUID
import java.util.zip.GZIPOutputStream

/**
 * Deterministic, offline-safe high-detail network sample suite for verifying FridaScope's
 * HTTP status codes, headers, inline/full (>4 KB) request & response bodies, gzip decoding,
 * binary placeholders, redirects, error streams (401/404/500), and transport exceptions
 * (`UnknownHostException`, `ConnectException`, `SocketTimeoutException`) with full call stacks.
 *
 * All live endpoints run strictly against the fixture's loopback server (`127.0.0.1`), and the
 * DNS failure scenario uses the RFC 2606 reserved `.invalid` TLD so no external host is contacted.
 */
object NetworkSampleSuite {

    data class SampleOutcome(
        val name: String,
        val status: String,
        val detail: String,
    )

    data class SuiteResult(
        val outcomes: List<SampleOutcome>,
    ) {
        val passedCount: Int get() = outcomes.count { !it.status.startsWith("UNEXPECTED") }

        fun formatSummary(port: Int): String = buildString {
            appendLine("High-Detail Network Suite Complete ($passedCount/${outcomes.size}) @ 127.0.0.1:$port")
            for (o in outcomes) {
                appendLine("- ${o.name}: ${o.status} (${o.detail})")
            }
        }.trimEnd()
    }

    private val SAMPLE_PNG_HEADER = byteArrayOf(
        0x89.toByte(), 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
        0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4.toByte(),
        0x89.toByte(), 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41,
        0x54, 0x78, 0x9C.toByte(), 0x63, 0x00, 0x01, 0x00, 0x00,
        0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4.toByte(),
    )

    /**
     * Handles `/api/net/` loopback routes on the fixture's HTTP server.
     * Returns `true` when the request was handled by this suite.
     */
    fun handleServerRequest(
        requestLine: String,
        requestHeaders: Map<String, String>,
        requestBody: ByteArray,
        output: OutputStream,
    ): Boolean {
        val path = requestLine.split(' ').getOrNull(1)?.substringBefore('?') ?: return false
        if (!path.startsWith("/api/net/")) return false

        val reqId = requestHeaders["x-request-id"] ?: "none"

        when (path) {
            "/api/net/200-json" -> {
                val body = """{"status":"ok","scenario":"200-json","request_id":"$reqId","items":[{"id":1,"name":"sensor-alpha","active":true},{"id":2,"name":"relay-beta","active":false}],"meta":{"region":"local","version":"0.4.0"}}"""
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                    extraHeaders = listOf(
                        "X-Echo-Request-Id" to reqId,
                        "X-RateLimit-Remaining" to "42",
                        "Cache-Control" to "no-store",
                        "ETag" to "\"fixture-v4-200\"",
                        "Set-Cookie" to "fixture_session=FIXTURE_NET_COOKIE_200; Path=/; HttpOnly",
                    ),
                )
            }
            "/api/net/201-created" -> {
                val body = """{"status":"created","order_id":"ord-2026-042","echo_bytes":${requestBody.size},"request_id":"$reqId"}"""
                writeResponse(
                    output = output,
                    statusCode = 201,
                    reason = "Created",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                    extraHeaders = listOf(
                        "Location" to "/api/net/orders/ord-2026-042",
                        "X-Echo-Request-Id" to reqId,
                    ),
                )
            }
            "/api/net/200-large-json" -> {
                val records = (1..90).joinToString(",") { idx ->
                    """{"index":$idx,"code":"ITEM-${idx.toString().padStart(3, '0')}","note":"deterministic-large-response-payload-entry"}"""
                }
                val body = """{"status":"ok","scenario":"200-large-json","request_bytes":${requestBody.size},"records":[$records]}"""
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                    extraHeaders = listOf(
                        "X-Payload-Class" to "large-json",
                        "X-Echo-Request-Id" to reqId,
                    ),
                )
            }
            "/api/net/302-redirect" -> {
                val body = """{"redirected":true,"to":"/api/net/redirect-target"}"""
                writeResponse(
                    output = output,
                    statusCode = 302,
                    reason = "Found",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                    extraHeaders = listOf("Location" to "/api/net/redirect-target"),
                )
            }
            "/api/net/redirect-target" -> {
                val body = """{"status":"ok","scenario":"redirect-target","hop":1}"""
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                )
            }
            "/api/net/401-unauthorized" -> {
                val body = """{"error":"unauthorized","message":"Missing or expired fixture bearer token","code":"E_AUTH_401"}"""
                writeResponse(
                    output = output,
                    statusCode = 401,
                    reason = "Unauthorized",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                    extraHeaders = listOf("WWW-Authenticate" to "Bearer realm=\"fridascope-fixture\""),
                )
            }
            "/api/net/404-not-found" -> {
                val body = """{"error":"not_found","message":"Fixture resource does not exist","code":"E_NOT_FOUND_404"}"""
                writeResponse(
                    output = output,
                    statusCode = 404,
                    reason = "Not Found",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                )
            }
            "/api/net/500-server-error" -> {
                val body = """{"error":"internal_error","message":"Synthetic server failure for errorStream verification","code":"E_SRV_500"}"""
                writeResponse(
                    output = output,
                    statusCode = 500,
                    reason = "Internal Server Error",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                    extraHeaders = listOf("Retry-After" to "5"),
                )
            }
            "/api/net/binary-png" -> {
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "image/png",
                    body = SAMPLE_PNG_HEADER,
                    extraHeaders = listOf("X-Fixture-Asset" to "1x1-png-header"),
                )
            }
            "/api/net/form-urlencoded" -> {
                val echo = String(requestBody, Charsets.UTF_8).take(256)
                val body = "accepted=true\nreceived=$echo\n"
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "text/plain; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                )
            }
            "/api/net/gzip-json" -> {
                val raw = """{"status":"ok","scenario":"gzip-json","compressed":true,"message":"Verify FridaScope gunzips response previews"}""".toByteArray(Charsets.UTF_8)
                val compressed = gzipBytes(raw)
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "application/json; charset=utf-8",
                    body = compressed,
                    extraHeaders = listOf("Content-Encoding" to "gzip"),
                )
            }
            "/api/net/slow-timeout" -> {
                runCatching { Thread.sleep(1_500L) }
                val body = """{"status":"slow"}"""
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                )
            }
            "/api/net/raw-post" -> {
                val body = """{"status":"ok","scenario":"raw-post","bytes":${requestBody.size}}"""
                writeResponse(
                    output = output,
                    statusCode = 200,
                    reason = "OK",
                    contentType = "application/json; charset=utf-8",
                    body = body.toByteArray(Charsets.UTF_8),
                )
            }
            else -> return false
        }
        return true
    }

    fun runAll(port: Int): SuiteResult {
        val outcomes = mutableListOf<SampleOutcome>()
        outcomes += scenarioGetJson200(port)
        outcomes += scenarioPostJson201(port)
        outcomes += scenarioPutLargeJson(port)
        outcomes += scenarioRedirect302(port)
        outcomes += scenarioUnauthorized401(port)
        outcomes += scenarioNotFound404(port)
        outcomes += scenarioServerError500(port)
        outcomes += scenarioBinaryPng(port)
        outcomes += scenarioFormUrlEncoded(port)
        outcomes += scenarioGzipJson(port)
        outcomes += scenarioDnsFailureInvalidTld()
        outcomes += scenarioConnectRefusedClosedPort()
        outcomes += scenarioReadTimeout(port)
        outcomes += scenarioRawSocketPost(port)
        return SuiteResult(outcomes)
    }

    private fun scenarioGetJson200(port: Int): SampleOutcome =
        executeHttp(
            name = "200-json",
            url = "http://127.0.0.1:$port/api/net/200-json?filter=active&limit=2&api_key=FIXTURE_NET_QUERY_200",
            method = "GET",
            headers = mapOf(
                "Authorization" to "Bearer FIXTURE_NET_BEARER_200",
                "Accept" to "application/json",
                "Accept-Language" to "en-US,en;q=0.9",
                "X-Trace-Mode" to "high-detail",
                "X-Request-Id" to "req-${UUID.randomUUID().toString().take(8)}",
            ),
            expectedStatus = 200,
        )

    private fun scenarioPostJson201(port: Int): SampleOutcome {
        val body = """{"action":"create_order","customer":"fixture-user","items":[{"sku":"SKU-101","qty":2,"price":19.50}],"metadata":{"source":"test-fixture","notes":"high-detail-post"}}"""
        return executeHttp(
            name = "201-created",
            url = "http://127.0.0.1:$port/api/net/201-created",
            method = "POST",
            headers = mapOf(
                "Content-Type" to "application/json; charset=utf-8",
                "Authorization" to "Bearer FIXTURE_NET_BEARER_201",
                "X-Request-Id" to "req-${UUID.randomUUID().toString().take(8)}",
            ),
            bodyBytes = body.toByteArray(Charsets.UTF_8),
            expectedStatus = 201,
        )
    }

    private fun scenarioPutLargeJson(port: Int): SampleOutcome {
        val items = (1..75).joinToString(",") { idx ->
            """{"id":$idx,"name":"fixture-item-$idx","description":"large-request-body-verification-entry"}"""
        }
        val body = """{"scenario":"200-large-json","items":[$items]}"""
        return executeHttp(
            name = "200-large-json",
            url = "http://127.0.0.1:$port/api/net/200-large-json",
            method = "PUT",
            headers = mapOf(
                "Content-Type" to "application/json; charset=utf-8",
                "X-Payload-Class" to "large-put",
                "X-Request-Id" to "req-${UUID.randomUUID().toString().take(8)}",
            ),
            bodyBytes = body.toByteArray(Charsets.UTF_8),
            expectedStatus = 200,
        )
    }

    private fun scenarioRedirect302(port: Int): SampleOutcome =
        executeHttp(
            name = "302-redirect",
            url = "http://127.0.0.1:$port/api/net/302-redirect",
            method = "GET",
            headers = mapOf("X-Trace-Mode" to "redirect"),
            expectedStatus = 200,
        )

    private fun scenarioUnauthorized401(port: Int): SampleOutcome =
        executeHttp(
            name = "401-unauthorized",
            url = "http://127.0.0.1:$port/api/net/401-unauthorized",
            method = "GET",
            headers = mapOf("Authorization" to "Bearer EXPIRED_FIXTURE_TOKEN"),
            expectedStatus = 401,
        )

    private fun scenarioNotFound404(port: Int): SampleOutcome =
        executeHttp(
            name = "404-not-found",
            url = "http://127.0.0.1:$port/api/net/404-not-found",
            method = "POST",
            headers = mapOf("Content-Type" to "application/json; charset=utf-8"),
            bodyBytes = """{"lookup_id":"missing-999"}""".toByteArray(Charsets.UTF_8),
            expectedStatus = 404,
        )

    private fun scenarioServerError500(port: Int): SampleOutcome =
        executeHttp(
            name = "500-server-error",
            url = "http://127.0.0.1:$port/api/net/500-server-error",
            method = "GET",
            headers = mapOf("X-Trace-Mode" to "error-500"),
            expectedStatus = 500,
        )

    private fun scenarioBinaryPng(port: Int): SampleOutcome =
        executeHttp(
            name = "binary-png",
            url = "http://127.0.0.1:$port/api/net/binary-png",
            method = "GET",
            headers = mapOf("Accept" to "image/png"),
            expectedStatus = 200,
        )

    private fun scenarioFormUrlEncoded(port: Int): SampleOutcome {
        val form = "user=" + URLEncoder.encode("fixture tester", "UTF-8") +
            "&scope=" + URLEncoder.encode("network:read", "UTF-8") +
            "&client_id=fridascope-fixture"
        return executeHttp(
            name = "form-urlencoded",
            url = "http://127.0.0.1:$port/api/net/form-urlencoded",
            method = "POST",
            headers = mapOf("Content-Type" to "application/x-www-form-urlencoded"),
            bodyBytes = form.toByteArray(Charsets.UTF_8),
            expectedStatus = 200,
        )
    }

    private fun scenarioGzipJson(port: Int): SampleOutcome =
        executeHttp(
            name = "gzip-json",
            url = "http://127.0.0.1:$port/api/net/gzip-json",
            method = "GET",
            headers = mapOf("Accept-Encoding" to "gzip"),
            expectedStatus = 200,
        )

    private fun scenarioDnsFailureInvalidTld(): SampleOutcome =
        executeExpectingError(
            name = "dns-unknown-host",
            url = "http://nonexistent.invalid/api/dns-fail",
            method = "POST",
            headers = mapOf("Content-Type" to "application/json; charset=utf-8"),
            bodyBytes = """{"probe":"dns-failure"}""".toByteArray(Charsets.UTF_8),
            readTimeoutMs = 2_000,
        )

    private fun scenarioConnectRefusedClosedPort(): SampleOutcome {
        val closedPort = runCatching { ServerSocket(0).use { it.localPort } }.getOrDefault(1)
        return executeExpectingError(
            name = "connect-refused",
            url = "http://127.0.0.1:$closedPort/api/connect-refused",
            method = "GET",
            headers = mapOf("X-Trace-Mode" to "connect-refused"),
            readTimeoutMs = 1_500,
        )
    }

    private fun scenarioReadTimeout(port: Int): SampleOutcome =
        executeExpectingError(
            name = "read-timeout",
            url = "http://127.0.0.1:$port/api/net/slow-timeout",
            method = "GET",
            headers = mapOf("X-Trace-Mode" to "read-timeout"),
            readTimeoutMs = 300,
        )

    private fun scenarioRawSocketPost(port: Int): SampleOutcome {
        return try {
            val body = """{"scenario":"raw-post","socket":"java.net.Socket"}""".toByteArray(Charsets.UTF_8)
            val raw = (
                "POST /api/net/raw-post HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:$port\r\n" +
                    "Content-Type: application/json; charset=utf-8\r\n" +
                    "X-Trace-Mode: raw-socket\r\n" +
                    "Content-Length: ${body.size}\r\n" +
                    "Connection: close\r\n\r\n"
                ).toByteArray(Charsets.ISO_8859_1)
            Socket("127.0.0.1", port).use { sock ->
                sock.soTimeout = 2_000
                sock.getOutputStream().apply {
                    write(raw)
                    write(body)
                    flush()
                }
                val bytes = sock.getInputStream().readBytes()
                if (bytes.isNotEmpty()) {
                    SampleOutcome("raw-socket-post", "OK", "${bytes.size}B")
                } else {
                    SampleOutcome("raw-socket-post", "UNEXPECTED", "empty response")
                }
            }
        } catch (err: Exception) {
            SampleOutcome("raw-socket-post", "UNEXPECTED", err.javaClass.simpleName)
        }
    }

    private fun executeHttp(
        name: String,
        url: String,
        method: String,
        headers: Map<String, String>,
        bodyBytes: ByteArray? = null,
        expectedStatus: Int,
        readTimeoutMs: Int = 3_000,
    ): SampleOutcome {
        return try {
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                instanceFollowRedirects = true
                connectTimeout = 2_000
                readTimeout = readTimeoutMs
                for ((k, v) in headers) {
                    setRequestProperty(k, v)
                }
                if (bodyBytes != null) {
                    doOutput = true
                    outputStream.use { out ->
                        out.write(bodyBytes)
                        out.flush()
                    }
                }
            }
            val code = conn.responseCode
            val stream = if (code in 200..399) conn.inputStream else conn.errorStream
            val bytesRead = runCatching { stream?.use { it.readBytes().size } ?: 0 }.getOrDefault(0)
            conn.disconnect()
            val status = if (code == expectedStatus) "$code" else "UNEXPECTED($code)"
            SampleOutcome(name, status, "${bytesRead}B")
        } catch (err: Exception) {
            SampleOutcome(name, "UNEXPECTED", "${err.javaClass.simpleName}: ${err.message.orEmpty().take(60)}")
        }
    }

    private fun executeExpectingError(
        name: String,
        url: String,
        method: String,
        headers: Map<String, String>,
        bodyBytes: ByteArray? = null,
        readTimeoutMs: Int,
    ): SampleOutcome {
        return try {
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                requestMethod = method
                connectTimeout = 1_500
                readTimeout = readTimeoutMs
                for ((k, v) in headers) {
                    setRequestProperty(k, v)
                }
                if (bodyBytes != null) {
                    doOutput = true
                    outputStream.use { out ->
                        out.write(bodyBytes)
                        out.flush()
                    }
                }
            }
            val code = conn.responseCode
            runCatching { conn.inputStream?.use { it.readBytes() } }
            conn.disconnect()
            SampleOutcome(name, "UNEXPECTED($code)", "expected transport error")
        } catch (err: Exception) {
            SampleOutcome(name, "ERR(${err.javaClass.simpleName})", err.message.orEmpty().take(48))
        }
    }

    private fun writeResponse(
        output: OutputStream,
        statusCode: Int,
        reason: String,
        contentType: String,
        body: ByteArray,
        extraHeaders: List<Pair<String, String>> = emptyList(),
    ) {
        val sb = StringBuilder()
        sb.append("HTTP/1.1 ").append(statusCode).append(' ').append(reason).append("\r\n")
        sb.append("Content-Type: ").append(contentType).append("\r\n")
        for ((k, v) in extraHeaders) {
            sb.append(k).append(": ").append(v).append("\r\n")
        }
        sb.append("Content-Length: ").append(body.size).append("\r\n")
        sb.append("Connection: close\r\n\r\n")
        runCatching {
            output.write(sb.toString().toByteArray(Charsets.ISO_8859_1))
            output.write(body)
            output.flush()
        }
    }

    private fun gzipBytes(raw: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(raw) }
        return out.toByteArray()
    }
}
