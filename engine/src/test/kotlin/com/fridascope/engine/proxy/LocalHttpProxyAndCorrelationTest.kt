package com.fridascope.engine.proxy

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.aggregation.EventAggregator
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.persistence.InMemoryPayloadStore
import com.fridascope.engine.ssl.LocalCaGenerator
import com.fridascope.engine.ssl.LocalCaMaterial
import com.fridascope.engine.text.TextBounds
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LocalHttpProxyAndCorrelationTest {

    private val json = Json { ignoreUnknownKeys = true }

    private class StubTransport : FridaTransport {
        var callback: NativeSessionCallback? = null
        override fun fridaVersion(): String = "17.32.1-test"
        override fun pingServer(address: String): String = "ok"
        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            this.callback = callback
            return object : ActiveTransportSession {
                override val pid: Int = 9999
                override fun postMessage(messageJson: String) {}
                override fun close() {}
            }
        }
    }

    private fun buildClientSslContextTrusting(caCert: X509Certificate): SSLContext {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("test-ca", caCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(ks)
        }
        return SSLContext.getInstance("TLS").apply {
            init(null, tmf.trustManagers, null)
        }
    }

    private fun buildServerSslContext(ca: LocalCaMaterial, leafHost: String): SSLContext {
        val leaf = LocalCaGenerator.issueLeafCertificate(ca, leafHost)
        val password = "test-server-pass".toCharArray()
        val ks = KeyStore.getInstance("PKCS12").apply {
            load(null, password)
            setKeyEntry("server", leaf.privateKey, password, arrayOf(leaf.certificate, ca.certificate))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(ks, password)
        }
        return SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, null, null)
        }
    }

    private fun startOriginServer(
        serverSocket: ServerSocket,
        handler: (Socket) -> Unit,
    ): Thread {
        return Thread({
            while (!serverSocket.isClosed) {
                val client = try {
                    serverSocket.accept()
                } catch (_: Exception) {
                    break
                }
                Thread({
                    client.use { sock ->
                        sock.soTimeout = 5_000
                        runCatching { handler(sock) }
                    }
                }, "test-origin-conn").apply {
                    isDaemon = true
                    start()
                }
            }
        }, "test-origin-accept").apply {
            isDaemon = true
            start()
        }
    }

    private data class ClientHttpResult(
        val head: HttpResponseHead,
        val body: ByteArray,
    )

    private fun sendRawRequestAndReadResponse(
        requestMethod: String,
        rawRequest: String,
        input: InputStream,
        output: OutputStream,
    ): ClientHttpResult {
        output.write(rawRequest.toByteArray(Charsets.ISO_8859_1))
        output.flush()
        var respHead = HttpWireCodec.readResponseHead(input)!!
        while (respHead.statusCode in 100..199 && respHead.statusCode != 101) {
            respHead = HttpWireCodec.readResponseHead(input)!!
        }
        val (framing, len) = HttpWireCodec.determineResponseFraming(requestMethod, respHead)
        val sink = ByteArrayOutputStream()
        val bodyRes = HttpWireCodec.relayBody(
            framing = framing,
            contentLength = len,
            input = input,
            output = sink,
            maxCaptureBytes = 1024 * 1024,
        )
        return ClientHttpResult(respHead, bodyRes.capturedBytes)
    }

    @Test
    fun plainHttpCapturesExactStatusCodesHeadChunkedExtensionsTrailersAndLargeBodies() {
        val payloadStore = InMemoryPayloadStore()
        val transport = StubTransport()
        val engine = TraceEngine(
            transport = transport,
            payloadStore = payloadStore,
            scriptLoader = { "// stub" },
            checkpointIntervalMs = 0L,
        )
        val sessionId = engine.startTrace("com.example.proxytest", AttachMode.SPAWN, setOf(HookProfile.NETWORK))
            .getOrThrow()

        val statusCodes = listOf(200, 201, 204, 301, 304, 400, 404, 500, 503)
        val largeBodyText = "L".repeat(6_000)

        val originServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val originPort = originServer.localPort
        startOriginServer(originServer) { sock ->
            val input = BufferedInputStream(sock.getInputStream())
            val output = sock.getOutputStream()
            while (true) {
                val req = HttpWireCodec.readRequestHead(input) ?: break
                val (reqFraming, reqLen) = HttpWireCodec.determineRequestFraming(req)
                if (reqFraming != BodyFraming.NONE) {
                    HttpWireCodec.relayBody(reqFraming, reqLen, input, ByteArrayOutputStream(), 0)
                }

                when {
                    req.target.startsWith("/status/") -> {
                        val code = req.target.removePrefix("/status/").toInt()
                        val reason = when (code) {
                            200 -> "OK"
                            201 -> "Created"
                            204 -> "No Content"
                            301 -> "Moved Permanently"
                            304 -> "Not Modified"
                            400 -> "Bad Request"
                            404 -> "Not Found"
                            500 -> "Internal Server Error"
                            503 -> "Service Unavailable"
                            else -> "Status"
                        }
                        if (code == 204 || code == 304) {
                            val resp = "HTTP/1.1 $code $reason\r\nX-Code: $code\r\n\r\n"
                            output.write(resp.toByteArray(Charsets.ISO_8859_1))
                            output.flush()
                        } else {
                            val body = "body-$code"
                            val resp = buildString {
                                append("HTTP/1.1 $code $reason\r\n")
                                append("Content-Type: text/plain\r\n")
                                append("Content-Length: ${body.length}\r\n")
                                if (code == 301) append("Location: /moved\r\n")
                                append("\r\n")
                                append(body)
                            }
                            output.write(resp.toByteArray(Charsets.ISO_8859_1))
                            output.flush()
                        }
                    }
                    req.target == "/head-check" -> {
                        // HEAD MUST NOT carry body even with non-zero Content-Length.
                        val resp = "HTTP/1.1 200 OK\r\nContent-Length: 98765\r\nContent-Type: text/plain\r\n\r\n"
                        output.write(resp.toByteArray(Charsets.ISO_8859_1))
                        output.flush()
                    }
                    req.target == "/chunked-ext" -> {
                        val resp = buildString {
                            append("HTTP/1.1 200 OK\r\n")
                            append("Content-Type: text/plain\r\n")
                            append("Transfer-Encoding: chunked\r\n")
                            append("Trailer: X-Trailer, X-Checksum\r\n")
                            append("\r\n")
                            append("5;ext=foo;bar=1\r\n")
                            append("Hello\r\n")
                            append("6;meta=ok\r\n")
                            append(" World\r\n")
                            append("0;final=yes\r\n")
                            append("X-Trailer: done\r\n")
                            append("X-Checksum: abc123\r\n")
                            append("\r\n")
                        }
                        output.write(resp.toByteArray(Charsets.ISO_8859_1))
                        output.flush()
                    }
                    req.target == "/after-chunked" -> {
                        val body = "keep-alive-ok"
                        val resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\n\r\n$body"
                        output.write(resp.toByteArray(Charsets.ISO_8859_1))
                        output.flush()
                    }
                    req.target == "/large" -> {
                        val resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${largeBodyText.length}\r\n\r\n$largeBodyText"
                        output.write(resp.toByteArray(Charsets.ISO_8859_1))
                        output.flush()
                    }
                    else -> {
                        output.write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                        output.flush()
                    }
                }
            }
        }

        val capturedExchanges = CopyOnWriteArrayList<ProxyHttpExchange>()
        val proxy = LocalHttpProxy(
            caProvider = { null },
            onExchange = { ex ->
                capturedExchanges.add(ex)
                engine.ingestProxyExchange(ex)
            },
        )
        val proxyPort = proxy.start(port = 0).getOrThrow()
        assertEquals(ProxyStatus.RUNNING, proxy.state.value.status)
        assertEquals(proxyPort, proxy.state.value.port)

        try {
            Socket("127.0.0.1", proxyPort).use { client ->
                client.soTimeout = 5_000
                val clientIn = BufferedInputStream(client.getInputStream())
                val clientOut = client.getOutputStream()

                for (code in statusCodes) {
                    val req = "GET http://127.0.0.1:$originPort/status/$code HTTP/1.1\r\n" +
                        "Host: 127.0.0.1:$originPort\r\n" +
                        "Proxy-Connection: keep-alive\r\n\r\n"
                    val res = sendRawRequestAndReadResponse("GET", req, clientIn, clientOut)
                    assertEquals(code, res.head.statusCode, "Mismatch for status $code")
                    if (code != 204 && code != 304) {
                        assertEquals("body-$code", String(res.body, Charsets.UTF_8))
                    } else {
                        assertEquals(0, res.body.size)
                    }
                }

                // HEAD response with non-zero Content-Length must not hang.
                val headRes = sendRawRequestAndReadResponse(
                    "HEAD",
                    "HEAD http://127.0.0.1:$originPort/head-check HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\n\r\n",
                    clientIn,
                    clientOut,
                )
                assertEquals(200, headRes.head.statusCode)
                assertEquals(0, headRes.body.size)

                // Chunked response with ;chunk-ext and trailers, followed by another request on SAME keep-alive socket.
                val chunkedRes = sendRawRequestAndReadResponse(
                    "GET",
                    "GET http://127.0.0.1:$originPort/chunked-ext HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\n\r\n",
                    clientIn,
                    clientOut,
                )
                assertEquals(200, chunkedRes.head.statusCode)
                assertEquals("Hello World", String(chunkedRes.body, Charsets.UTF_8))

                val afterChunkedRes = sendRawRequestAndReadResponse(
                    "GET",
                    "GET http://127.0.0.1:$originPort/after-chunked HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\n\r\n",
                    clientIn,
                    clientOut,
                )
                assertEquals(200, afterChunkedRes.head.statusCode)
                assertEquals("keep-alive-ok", String(afterChunkedRes.body, Charsets.UTF_8))

                // Large (>4 KB) response streams byte-exact to client and persists full body in PayloadStore.
                val largeRes = sendRawRequestAndReadResponse(
                    "GET",
                    "GET http://127.0.0.1:$originPort/large HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\nConnection: close\r\n\r\n",
                    clientIn,
                    clientOut,
                )
                assertEquals(200, largeRes.head.statusCode)
                assertEquals(largeBodyText, String(largeRes.body, Charsets.UTF_8))
            }

            val report = assertNotNull(engine.stopTrace())
            val proxyEvents = report.events.filter { it.api == "Proxy.http" }
            assertEquals(statusCodes.size + 4, proxyEvents.size)

            for (code in statusCodes) {
                val matching = proxyEvents.firstOrNull { it.args["url"]?.endsWith("/status/$code") == true }
                assertNotNull(matching, "Missing trace event for /status/$code")
                assertEquals(code.toString(), matching.args["status"])
                assertEquals("proxy", matching.args["source"])
            }

            val chunkedEvent = proxyEvents.first { it.args["url"]?.endsWith("/chunked-ext") == true }
            assertEquals("Hello World", chunkedEvent.args["response_body"])

            val largeEvent = proxyEvents.first { it.args["url"]?.endsWith("/large") == true }
            assertEquals("true", largeEvent.args["response_body_truncated"])
            assertTrue(largeEvent.args["response_body"]!!.length <= TextBounds.DEFAULT_MAX_BODY_LENGTH)
            val storedId = assertNotNull(largeEvent.args["response_body_id"])
            val stored = assertNotNull(engine.loadFullBody(sessionId, storedId))
            assertEquals(largeBodyText, stored.bodyText)

            // Verify canonical top-level SessionReport JSON schema has no unexpected fields.
            val exported = assertNotNull(engine.exportReportJson())
            val topKeys = json.parseToJsonElement(exported).jsonObject.keys
            assertEquals(
                setOf(
                    "session_id",
                    "package",
                    "started_at",
                    "stopped_at",
                    "mode",
                    "profiles",
                    "events",
                    "summary",
                    "detections",
                    "dropped_events",
                    "avoid_root_detection",
                    "codeshare_scripts",
                ),
                topKeys,
            )
        } finally {
            proxy.stop()
            originServer.close()
        }
        assertEquals(ProxyStatus.STOPPED, proxy.state.value.status)
    }

    @Test
    fun httpsConnectMitmCapturesExactStatusCodesAndPresentsCaSignedLeafCert() {
        val proxyCa = LocalCaGenerator.generateCa(commonName = "FridaScope Test Proxy CA")
        val originCa = LocalCaGenerator.generateCa(commonName = "Origin Test CA")
        val originSslCtx = buildServerSslContext(originCa, "127.0.0.1")
        val upstreamTrustCtx = buildClientSslContextTrusting(originCa.certificate)
        val clientTrustCtx = buildClientSslContextTrusting(proxyCa.certificate)

        val originServer = originSslCtx.serverSocketFactory.createServerSocket(
            0,
            50,
            InetAddress.getByName("127.0.0.1"),
        ) as SSLServerSocket
        val originPort = originServer.localPort

        startOriginServer(originServer) { sock ->
            val input = BufferedInputStream(sock.getInputStream())
            val output = sock.getOutputStream()
            while (true) {
                val req = HttpWireCodec.readRequestHead(input) ?: break
                val (reqFraming, reqLen) = HttpWireCodec.determineRequestFraming(req)
                if (reqFraming != BodyFraming.NONE) {
                    HttpWireCodec.relayBody(reqFraming, reqLen, input, ByteArrayOutputStream(), 0)
                }
                if (req.method == "HEAD") {
                    output.write("HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                    continue
                }
                val code = req.target.removePrefix("/tls/").toInt()
                if (code == 204 || code == 304) {
                    output.write("HTTP/1.1 $code NoBody\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                } else {
                    val body = """{"tls_status":$code}"""
                    val resp = "HTTP/1.1 $code Status$code\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\n\r\n$body"
                    output.write(resp.toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                }
            }
        }

        val engine = TraceEngine(transport = StubTransport(), scriptLoader = { "// stub" }, checkpointIntervalMs = 0L)
        engine.startTrace("com.example.tlstest", AttachMode.SPAWN, setOf(HookProfile.NETWORK)).getOrThrow()

        val proxy = LocalHttpProxy(
            caProvider = { proxyCa },
            onExchange = { engine.ingestProxyExchange(it) },
            upstreamSslSocketFactoryProvider = { upstreamTrustCtx.socketFactory },
        )
        val proxyPort = proxy.start(port = 0).getOrThrow()

        val codes = listOf(200, 201, 204, 301, 304, 400, 404, 500, 503)
        try {
            Socket("127.0.0.1", proxyPort).use { rawSocket ->
                rawSocket.soTimeout = 5_000
                val rawOut = rawSocket.getOutputStream()
                val rawIn = rawSocket.getInputStream()

                rawOut.write("CONNECT 127.0.0.1:$originPort HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                rawOut.flush()
                val connectResp = HttpWireCodec.readResponseHead(rawIn)!!
                assertEquals(200, connectResp.statusCode)

                val tlsSocket = clientTrustCtx.socketFactory.createSocket(
                    rawSocket,
                    "127.0.0.1",
                    originPort,
                    true,
                ) as SSLSocket
                val params = tlsSocket.sslParameters
                params.endpointIdentificationAlgorithm = "HTTPS"
                tlsSocket.sslParameters = params
                tlsSocket.startHandshake()

                // Verify client received leaf certificate signed by FridaScope Proxy CA for 127.0.0.1.
                val peerCerts = tlsSocket.session.peerCertificates.map { it as X509Certificate }
                assertTrue(peerCerts.isNotEmpty())
                peerCerts[0].verify(proxyCa.certificate.publicKey)
                assertEquals(proxyCa.certificate.subjectX500Principal, peerCerts[0].issuerX500Principal)

                val tlsIn = BufferedInputStream(tlsSocket.getInputStream())
                val tlsOut = tlsSocket.getOutputStream()

                for (code in codes) {
                    val res = sendRawRequestAndReadResponse(
                        "GET",
                        "GET /tls/$code HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\n\r\n",
                        tlsIn,
                        tlsOut,
                    )
                    assertEquals(code, res.head.statusCode)
                }

                val headRes = sendRawRequestAndReadResponse(
                    "HEAD",
                    "HEAD /tls/head HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\nConnection: close\r\n\r\n",
                    tlsIn,
                    tlsOut,
                )
                assertEquals(200, headRes.head.statusCode)
                assertEquals(0, headRes.body.size)
                tlsSocket.close()
            }

            val report = assertNotNull(engine.stopTrace())
            val httpsEvents = report.events.filter { it.api == "Proxy.https" }
            assertEquals(codes.size + 1, httpsEvents.size)
            for (code in codes) {
                val ev = httpsEvents.firstOrNull { it.args["url"]?.endsWith("/tls/$code") == true }
                assertNotNull(ev, "Missing HTTPS trace event for /tls/$code")
                assertEquals(code.toString(), ev.args["status"])
                assertEquals("https", ev.args["scheme"])
                assertEquals("proxy", ev.args["source"])
            }
        } finally {
            proxy.stop()
            originServer.close()
        }
    }

    @Test
    fun upstreamTlsHostnameVerificationRejectsMismatchedOriginCertificate() {
        val proxyCa = LocalCaGenerator.generateCa(commonName = "Proxy CA")
        val originCa = LocalCaGenerator.generateCa(commonName = "Origin CA")
        // Origin presents a cert valid ONLY for wrong-host.example, NOT 127.0.0.1!
        val originSslCtx = buildServerSslContext(originCa, "wrong-host.example")
        val upstreamTrustCtx = buildClientSslContextTrusting(originCa.certificate)

        val originServer = originSslCtx.serverSocketFactory.createServerSocket(
            0,
            50,
            InetAddress.getByName("127.0.0.1"),
        ) as SSLServerSocket
        val originPort = originServer.localPort
        startOriginServer(originServer) { sock ->
            runCatching { (sock as SSLSocket).startHandshake() }
        }

        val proxy = LocalHttpProxy(
            caProvider = { proxyCa },
            upstreamSslSocketFactoryProvider = { upstreamTrustCtx.socketFactory },
        )
        val proxyPort = proxy.start(port = 0).getOrThrow()

        try {
            Socket("127.0.0.1", proxyPort).use { client ->
                client.soTimeout = 5_000
                val out = client.getOutputStream()
                val inp = client.getInputStream()
                out.write("CONNECT 127.0.0.1:$originPort HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                out.flush()
                val resp = HttpWireCodec.readResponseHead(inp)!!
                assertEquals(502, resp.statusCode, "Expected 502 Bad Gateway when upstream cert SAN mismatches host")
            }
        } finally {
            proxy.stop()
            originServer.close()
        }
    }

    @Test
    fun expect100ContinueSupportsBothContinueAndImmediateRejectionWithoutDeadlock() {
        val originServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val originPort = originServer.localPort
        startOriginServer(originServer) { sock ->
            val input = BufferedInputStream(sock.getInputStream())
            val output = sock.getOutputStream()
            val req = HttpWireCodec.readRequestHead(input) ?: return@startOriginServer
            when (req.target) {
                "/upload-ok" -> {
                    output.write("HTTP/1.1 100 Continue\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                    val (_, len) = HttpWireCodec.determineRequestFraming(req)
                    val bodyRes = HttpWireCodec.relayFixedLengthBody(input, ByteArrayOutputStream(), len)
                    val echoed = "got:" + String(bodyRes.capturedBytes, Charsets.UTF_8)
                    val resp = "HTTP/1.1 200 OK\r\nContent-Length: ${echoed.length}\r\nConnection: close\r\n\r\n$echoed"
                    output.write(resp.toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                }
                "/upload-reject" -> {
                    // Immediately reject without reading body!
                    val msg = "rejected"
                    val resp = "HTTP/1.1 417 Expectation Failed\r\nContent-Length: ${msg.length}\r\nConnection: close\r\n\r\n$msg"
                    output.write(resp.toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                }
            }
        }

        val exchanges = CopyOnWriteArrayList<ProxyHttpExchange>()
        val proxy = LocalHttpProxy(caProvider = { null }, onExchange = { exchanges.add(it) })
        val proxyPort = proxy.start(port = 0).getOrThrow()

        try {
            // Case 1: 100 Continue -> client sends body -> 200 OK
            Socket("127.0.0.1", proxyPort).use { client ->
                client.soTimeout = 5_000
                val inp = BufferedInputStream(client.getInputStream())
                val out = client.getOutputStream()
                val payload = "uploaded-payload"
                val headersOnly = "POST http://127.0.0.1:$originPort/upload-ok HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:$originPort\r\n" +
                    "Expect: 100-continue\r\n" +
                    "Content-Length: ${payload.length}\r\n" +
                    "Connection: close\r\n\r\n"
                out.write(headersOnly.toByteArray(Charsets.ISO_8859_1))
                out.flush()

                val interim = HttpWireCodec.readResponseHead(inp)!!
                assertEquals(100, interim.statusCode)

                out.write(payload.toByteArray(Charsets.UTF_8))
                out.flush()

                val finalHead = HttpWireCodec.readResponseHead(inp)!!
                assertEquals(200, finalHead.statusCode)
                val (framing, len) = HttpWireCodec.determineResponseFraming("POST", finalHead)
                val body = HttpWireCodec.relayBody(framing, len, inp, ByteArrayOutputStream())
                assertEquals("got:$payload", String(body.capturedBytes, Charsets.UTF_8))
            }

            // Case 2: Immediate 417 rejection -> client never sends body and receives 417 without deadlock!
            Socket("127.0.0.1", proxyPort).use { client ->
                client.soTimeout = 5_000
                val inp = BufferedInputStream(client.getInputStream())
                val out = client.getOutputStream()
                val headersOnly = "POST http://127.0.0.1:$originPort/upload-reject HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:$originPort\r\n" +
                    "Expect: 100-continue\r\n" +
                    "Content-Length: 1024\r\n" +
                    "Connection: close\r\n\r\n"
                out.write(headersOnly.toByteArray(Charsets.ISO_8859_1))
                out.flush()

                val finalHead = HttpWireCodec.readResponseHead(inp)!!
                assertEquals(417, finalHead.statusCode)
                val (framing, len) = HttpWireCodec.determineResponseFraming("POST", finalHead)
                val body = HttpWireCodec.relayBody(framing, len, inp, ByteArrayOutputStream())
                assertEquals("rejected", String(body.capturedBytes, Charsets.UTF_8))
            }

            // Wait briefly for proxy worker callbacks to finish recording
            val deadline = System.currentTimeMillis() + 2_000L
            while (exchanges.size < 2 && System.currentTimeMillis() < deadline) {
                Thread.sleep(10)
            }
            assertEquals(2, exchanges.size)
            assertEquals(200, exchanges[0].statusCode)
            assertEquals(16L, exchanges[0].requestBodyBytes)
            assertEquals(417, exchanges[1].statusCode)
            assertEquals(0L, exchanges[1].requestBodyBytes)
        } finally {
            proxy.stop()
            originServer.close()
        }
    }

    @Test
    fun switchingProtocols101TransitionsToRawBidirectionalBytePipe() {
        val originServer = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
        val originPort = originServer.localPort
        startOriginServer(originServer) { sock ->
            val input = BufferedInputStream(sock.getInputStream())
            val output = sock.getOutputStream()
            val req = HttpWireCodec.readRequestHead(input) ?: return@startOriginServer
            assertEquals("/ws-upgrade", req.target)

            val resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: custom-proto\r\nConnection: Upgrade\r\n\r\n"
            output.write(resp.toByteArray(Charsets.ISO_8859_1))
            output.flush()

            // Raw non-HTTP bidirectional frames
            val line1 = HttpWireCodec.readLineAscii(input)
            assertEquals("RAW-FRAME-ALPHA", line1)
            output.write("RAW-ACK-ALPHA\n".toByteArray(Charsets.UTF_8))
            output.flush()

            val line2 = HttpWireCodec.readLineAscii(input)
            assertEquals("RAW-FRAME-BETA", line2)
            output.write("RAW-ACK-BETA\n".toByteArray(Charsets.UTF_8))
            output.flush()
        }

        val exchangeLatch = CountDownLatch(1)
        val exchanges = CopyOnWriteArrayList<ProxyHttpExchange>()
        val proxy = LocalHttpProxy(
            caProvider = { null },
            onExchange = {
                exchanges.add(it)
                exchangeLatch.countDown()
            },
        )
        val proxyPort = proxy.start(port = 0).getOrThrow()

        try {
            Socket("127.0.0.1", proxyPort).use { client ->
                client.soTimeout = 5_000
                val inp = BufferedInputStream(client.getInputStream())
                val out = client.getOutputStream()
                val req = "GET http://127.0.0.1:$originPort/ws-upgrade HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:$originPort\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Upgrade: custom-proto\r\n\r\n"
                out.write(req.toByteArray(Charsets.ISO_8859_1))
                out.flush()

                val resp = HttpWireCodec.readResponseHead(inp)!!
                assertEquals(101, resp.statusCode)

                out.write("RAW-FRAME-ALPHA\n".toByteArray(Charsets.UTF_8))
                out.flush()
                assertEquals("RAW-ACK-ALPHA", HttpWireCodec.readLineAscii(inp))

                out.write("RAW-FRAME-BETA\n".toByteArray(Charsets.UTF_8))
                out.flush()
                assertEquals("RAW-ACK-BETA", HttpWireCodec.readLineAscii(inp))
            }

            assertTrue(exchangeLatch.await(2, TimeUnit.SECONDS))
            assertEquals(101, exchanges.single().statusCode)
        } finally {
            proxy.stop()
            originServer.close()
        }
    }

    @Test
    fun selfProxyLoopProtectionRejectsLoopbackSelfTargetsWith508() {
        val ca = LocalCaGenerator.generateCa()
        val proxy = LocalHttpProxy(caProvider = { ca })
        val proxyPort = proxy.start(port = 0).getOrThrow()

        try {
            val loopRequests = listOf(
                "GET http://127.0.0.1:$proxyPort/self HTTP/1.1\r\nHost: 127.0.0.1:$proxyPort\r\n\r\n",
                "GET http://localhost:$proxyPort/self HTTP/1.1\r\nHost: localhost:$proxyPort\r\n\r\n",
                "CONNECT 127.0.0.1:$proxyPort HTTP/1.1\r\nHost: 127.0.0.1:$proxyPort\r\n\r\n",
                "CONNECT [::1]:$proxyPort HTTP/1.1\r\nHost: [::1]:$proxyPort\r\n\r\n",
            )
            for (rawReq in loopRequests) {
                Socket("127.0.0.1", proxyPort).use { client ->
                    client.soTimeout = 3_000
                    client.getOutputStream().write(rawReq.toByteArray(Charsets.ISO_8859_1))
                    client.getOutputStream().flush()
                    val resp = HttpWireCodec.readResponseHead(client.getInputStream())!!
                    assertEquals(508, resp.statusCode, "Expected 508 Loop Detected for: $rawReq")
                }
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun plainHttpMultiHostKeepAliveSwitchesUpstreamSocketsPerTarget() {
        fun startNamedOrigin(tag: String): ServerSocket {
            val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
            startOriginServer(server) { sock ->
                val input = BufferedInputStream(sock.getInputStream())
                val output = sock.getOutputStream()
                while (true) {
                    val req = HttpWireCodec.readRequestHead(input) ?: break
                    val body = "FROM-$tag:${req.target}"
                    val resp = "HTTP/1.1 200 OK\r\nX-Origin: $tag\r\nContent-Length: ${body.length}\r\n\r\n$body"
                    output.write(resp.toByteArray(Charsets.ISO_8859_1))
                    output.flush()
                }
            }
            return server
        }

        val serverA = startNamedOrigin("A")
        val serverB = startNamedOrigin("B")
        val proxy = LocalHttpProxy(caProvider = { null })
        val proxyPort = proxy.start(port = 0).getOrThrow()

        try {
            Socket("127.0.0.1", proxyPort).use { client ->
                client.soTimeout = 5_000
                val inp = BufferedInputStream(client.getInputStream())
                val out = client.getOutputStream()

                val res1 = sendRawRequestAndReadResponse(
                    "GET",
                    "GET http://127.0.0.1:${serverA.localPort}/one HTTP/1.1\r\nHost: 127.0.0.1:${serverA.localPort}\r\n\r\n",
                    inp,
                    out,
                )
                assertEquals("FROM-A:/one", String(res1.body, Charsets.UTF_8))

                // Switch target to Server B on the SAME persistent client socket!
                val res2 = sendRawRequestAndReadResponse(
                    "GET",
                    "GET http://127.0.0.1:${serverB.localPort}/two HTTP/1.1\r\nHost: 127.0.0.1:${serverB.localPort}\r\n\r\n",
                    inp,
                    out,
                )
                assertEquals("FROM-B:/two", String(res2.body, Charsets.UTF_8))

                // Switch back to Server A on the SAME persistent client socket!
                val res3 = sendRawRequestAndReadResponse(
                    "GET",
                    "GET http://127.0.0.1:${serverA.localPort}/three HTTP/1.1\r\nHost: 127.0.0.1:${serverA.localPort}\r\nConnection: close\r\n\r\n",
                    inp,
                    out,
                )
                assertEquals("FROM-A:/three", String(res3.body, Charsets.UTF_8))
            }
        } finally {
            proxy.stop()
            serverA.close()
            serverB.close()
        }
    }

    @Test
    fun dynamicCertificateProviderEnforcesBoundedLruNormalizationAndCaInvalidation() {
        val ca1 = LocalCaGenerator.generateCa(commonName = "CA One")
        val ca2 = LocalCaGenerator.generateCa(commonName = "CA Two")
        val provider = DynamicCertificateProvider(maxCacheEntries = 3)

        val ctxA1 = provider.sslContextForHost(ca1, "Example.COM:443")
        val ctxA2 = provider.sslContextForHost(ca1, "example.com")
        assertTrue(ctxA1 === ctxA2, "Normalized hostnames should reuse cached SSLContext")
        assertEquals(1, provider.cacheSize())

        provider.sslContextForHost(ca1, "[::1]")
        provider.sslContextForHost(ca1, "127.0.0.1")
        assertEquals(3, provider.cacheSize())

        // 4th distinct host evicts LRU entry, keeping cache bounded to 3.
        provider.sslContextForHost(ca1, "fourth.example")
        assertEquals(3, provider.cacheSize())

        // Switching CA automatically clears cache.
        val ctxCa2 = provider.sslContextForHost(ca2, "example.com")
        assertFalse(ctxA1 === ctxCa2)
        assertEquals(1, provider.cacheSize())

        provider.clear()
        assertEquals(0, provider.cacheSize())
    }

    @Test
    fun textBoundsPreservesCallStackAndStackTraceUpTo4Kb() {
        val longStack = (1..60).joinToString("\n") { i ->
            "com.example.app.NetworkClient.callStep$i(NetworkClient.kt:${100 + i})"
        }
        assertTrue(longStack.length > 1_500 && longStack.length < TextBounds.DEFAULT_MAX_BODY_LENGTH)

        val bounded = TextBounds.boundArgs(
            mapOf(
                "call_stack" to longStack,
                "stack_trace" to longStack,
                "note" to "x".repeat(400),
            ),
        )
        assertEquals(longStack, bounded["call_stack"])
        assertEquals(longStack, bounded["stack_trace"])
        assertEquals(TextBounds.DEFAULT_MAX_ARG_LENGTH, bounded["note"]!!.length)
    }

    @Test
    fun eventAggregatorUpdateEventArgsRekeysMaintainsTotalArgBytesAndMergesCollisions() {
        val aggregator = EventAggregator(maxUniqueRows = 100, maxTotalArgBytes = 2_000L)

        aggregator.record(
            timestampSeconds = 1.0,
            category = "network",
            api = "Proxy.https",
            args = mapOf(
                "proxy_exchange_id" to "px_1",
                "url" to "https://api.example.com/v1",
                "status" to "200",
            ),
        )
        val initialBytes = aggregator.currentTotalArgBytes()
        assertTrue(initialBytes > 0L)

        // Retroactive enrichment via eventId overload
        val updated = aggregator.updateEventArgs(
            eventId = "px_1",
            additionalArgs = mapOf(
                "call_stack" to "com.example.Repo.fetch(Repo.kt:42)",
                "thread_name" to "OkHttp Dispatcher",
                "host" to "api.example.com",
            ),
        )
        assertTrue(updated)

        val eventsAfterUpdate = aggregator.events()
        assertEquals(1, eventsAfterUpdate.size)
        assertEquals("com.example.Repo.fetch(Repo.kt:42)", eventsAfterUpdate[0].args["call_stack"])
        assertTrue(aggregator.summary().hosts.contains("api.example.com"))

        // Exact totalArgBytes invariant check
        val expectedBytes = eventsAfterUpdate.sumOf { ev ->
            ev.args.entries.sumOf { (k, v) -> k.length.toLong() + v.length.toLong() }
        }
        assertEquals(expectedBytes, aggregator.currentTotalArgBytes())

        // Recording an identical event after re-keying MUST aggregate on the NEW key (count == 2).
        aggregator.record(
            timestampSeconds = 1.5,
            category = "network",
            api = "Proxy.https",
            args = eventsAfterUpdate[0].args,
        )
        assertEquals(1, aggregator.events().size)
        assertEquals(2, aggregator.events()[0].count)

        // Collision merge check: record a second event, then update its args to match the first event's args.
        aggregator.record(
            timestampSeconds = 2.0,
            category = "network",
            api = "Proxy.https",
            args = mapOf("proxy_exchange_id" to "px_2", "url" to "https://api.example.com/other"),
        )
        assertEquals(2, aggregator.events().size)

        val targetArgs = eventsAfterUpdate[0].args
        val merged = aggregator.updateEventArgs(
            predicate = { it.args["proxy_exchange_id"] == "px_2" },
            transformArgs = { targetArgs },
        )
        assertNotNull(merged)
        assertEquals(1, aggregator.events().size)
        assertEquals(3, aggregator.events()[0].count)
        assertEquals(expectedBytes, aggregator.currentTotalArgBytes())
    }

    @Test
    fun bidirectionalCorrelationHandlesHookFirstProxyFirstSlowRequestsHucCoalescingAndConcurrency() {
        var fakeClockMs = 1_000_000L
        val transport = StubTransport()
        val engine = TraceEngine(
            transport = transport,
            scriptLoader = { "// stub" },
            checkpointIntervalMs = 0L,
            correlatorClockMs = { fakeClockMs },
        )
        engine.startTrace("com.example.corr", AttachMode.SPAWN, setOf(HookProfile.NETWORK)).getOrThrow()
        val cb = assertNotNull(transport.callback)

        fun sendHook(
            api: String,
            url: String,
            method: String,
            callStack: String,
            threadName: String,
            reqTsMs: Long,
        ) {
            val payload = """
                {
                  "type": "send",
                  "payload": {
                    "kind": "event",
                    "category": "network",
                    "api": ${json.encodeToString(kotlinx.serialization.serializer<String>(), api)},
                    "args": {
                      "url": ${json.encodeToString(kotlinx.serialization.serializer<String>(), url)},
                      "method": ${json.encodeToString(kotlinx.serialization.serializer<String>(), method)},
                      "call_stack": ${json.encodeToString(kotlinx.serialization.serializer<String>(), callStack)},
                      "thread_name": ${json.encodeToString(kotlinx.serialization.serializer<String>(), threadName)},
                      "req_ts_ms": "$reqTsMs"
                    }
                  }
                }
            """.trimIndent()
            cb.onScriptMessage(payload)
        }

        fun makeExchange(
            id: String,
            method: String,
            url: String,
            host: String,
            statusCode: Int,
            startedAtEpochMs: Long,
            durationMs: Long = 50L,
        ): ProxyHttpExchange = ProxyHttpExchange(
            exchangeId = id,
            scheme = "https",
            method = method,
            url = url,
            host = host,
            port = 443,
            pathAndQuery = url.substringAfter(host).ifEmpty { "/" },
            statusCode = statusCode,
            statusMessage = "Status$statusCode",
            startedAtEpochMs = startedAtEpochMs,
            durationMs = durationMs,
            requestHeaders = listOf("Host" to host),
            responseHeaders = listOf("Content-Type" to "application/json"),
            requestContentType = "",
            responseContentType = "application/json",
            requestBodyBytes = 0L,
            responseBodyBytes = 2L,
            requestBodyCaptured = ByteArray(0),
            responseBodyCaptured = "{}".toByteArray(),
        )

        // 1. Hook-first correlation (hook arrives before proxy completes)
        val stack1 = (1..25).joinToString("\n") { "com.example.App.hookFirst$it(App.kt:$it)" }
        sendHook(
            api = "OkHttp.request",
            url = "https://api.example.com:443/v1/orders",
            method = "POST",
            callStack = stack1,
            threadName = "main",
            reqTsMs = fakeClockMs,
        )
        fakeClockMs += 120L
        val ev1 = assertNotNull(
            engine.ingestProxyExchange(
                makeExchange(
                    id = "px_hook_first",
                    method = "POST",
                    url = "https://api.example.com/v1/orders",
                    host = "api.example.com",
                    statusCode = 201,
                    startedAtEpochMs = fakeClockMs - 100L,
                ),
            ),
        )
        assertEquals("201", ev1.args["status"])
        assertEquals(stack1, ev1.args["call_stack"])
        assertEquals("OkHttp.request", ev1.args["caller_api"])
        assertEquals("main", ev1.args["thread_name"])
        assertEquals("exact", ev1.args["correlation_confidence"])

        // 2. Proxy-first retroactive correlation (proxy arrives first, Frida batched hook arrives 200ms later)
        fakeClockMs += 5_000L
        val proxyFirstStart = fakeClockMs
        val ev2Initial = assertNotNull(
            engine.ingestProxyExchange(
                makeExchange(
                    id = "px_proxy_first",
                    method = "GET",
                    url = "https://api.example.com/v1/missing",
                    host = "api.example.com",
                    statusCode = 404,
                    startedAtEpochMs = proxyFirstStart,
                ),
            ),
        )
        assertNull(ev2Initial.args["call_stack"])
        assertEquals("404", ev2Initial.args["status"])

        fakeClockMs += 200L
        val stack2 = "com.example.ProfileRepo.loadProfile(ProfileRepo.kt:88)"
        sendHook(
            api = "OkHttp.request",
            url = "https://api.example.com/v1/missing",
            method = "GET",
            callStack = stack2,
            threadName = "io-pool-1",
            reqTsMs = proxyFirstStart + 10L,
        )
        val reportAfterRetro = assertNotNull(engine.currentReport())
        val ev2Enriched = reportAfterRetro.events.first { it.args["proxy_exchange_id"] == "px_proxy_first" }
        assertEquals("404", ev2Enriched.args["status"])
        assertEquals(stack2, ev2Enriched.args["call_stack"])
        assertEquals("OkHttp.request", ev2Enriched.args["caller_api"])
        assertEquals("io-pool-1", ev2Enriched.args["thread_name"])
        assertEquals("exact", ev2Enriched.args["correlation_confidence"])

        // 3. Slow request (>10s duration): hook arrives at T0, proxy finishes at T0 + 15_000ms (>10s match window, <30s retention!)
        fakeClockMs += 40_000L
        val slowStart = fakeClockMs
        val slowStack = "com.example.SlowDownloader.fetchReport(SlowDownloader.kt:55)"
        sendHook(
            api = "URL.openConnection",
            url = "https://slow.example.com/export",
            method = "",
            callStack = slowStack,
            threadName = "worker-slow",
            reqTsMs = slowStart,
        )
        // Advance clock by 15 seconds (>10s matchWindowMs, <= 30s retentionTtlMs)
        fakeClockMs += 15_000L
        val slowEv = assertNotNull(
            engine.ingestProxyExchange(
                makeExchange(
                    id = "px_slow_15s",
                    method = "GET",
                    url = "https://slow.example.com/export",
                    host = "slow.example.com",
                    statusCode = 200,
                    startedAtEpochMs = slowStart + 50L,
                    durationMs = 14_950L,
                ),
            ),
        )
        assertEquals("200", slowEv.args["status"])
        assertEquals(slowStack, slowEv.args["call_stack"])
        assertEquals("url", slowEv.args["correlation_confidence"])

        // 4. Duplicate HttpURLConnection hooks coalescing (openConnection + getResponseCode + exchange)
        fakeClockMs += 40_000L
        val hucStart = fakeClockMs
        val hucStackReq1 = "com.example.LegacyApi.fetchUser(LegacyApi.kt:31)"
        val hucStackInternal = "com.example.LegacyApi.readCode(LegacyApi.kt:45)"
        sendHook("URL.openConnection", "https://huc.example.com/user", "", hucStackReq1, "huc-thread-1", hucStart)
        sendHook("HttpURLConnection.getResponseCode", "https://huc.example.com/user", "GET", hucStackInternal, "huc-thread-1", hucStart + 15L)
        sendHook("HttpURLConnection.exchange", "https://huc.example.com/user", "GET", hucStackInternal, "huc-thread-1", hucStart + 15L)

        val hucEv1 = assertNotNull(
            engine.ingestProxyExchange(
                makeExchange(
                    id = "px_huc_1",
                    method = "GET",
                    url = "https://huc.example.com/user",
                    host = "huc.example.com",
                    statusCode = 200,
                    startedAtEpochMs = hucStart + 20L,
                ),
            ),
        )
        assertEquals(hucStackReq1, hucEv1.args["call_stack"], "Coalesced HUC hook should preserve earliest caller stack")
        assertEquals("exact", hucEv1.args["correlation_confidence"])

        // A second proxy exchange to the SAME URL without a new hook must NOT be polluted by coalesced duplicates!
        val hucEv2 = assertNotNull(
            engine.ingestProxyExchange(
                makeExchange(
                    id = "px_huc_2",
                    method = "GET",
                    url = "https://huc.example.com/user",
                    host = "huc.example.com",
                    statusCode = 503,
                    startedAtEpochMs = hucStart + 30L,
                ),
            ),
        )
        assertNull(hucEv2.args["call_stack"], "Coalesced HUC duplicates must not leak into subsequent requests")

        // 5. Concurrent identical URLs correlate deterministically 1-to-1 in FIFO / closest-timestamp order
        fakeClockMs += 40_000L
        val concStart = fakeClockMs
        sendHook("OkHttp.request", "https://concurrent.example.com/items", "GET", "com.example.CallerA.run(A.kt:10)", "thread-A", concStart)
        sendHook("OkHttp.request", "https://concurrent.example.com/items", "GET", "com.example.CallerB.run(B.kt:20)", "thread-B", concStart)

        val concEv1 = assertNotNull(
            engine.ingestProxyExchange(
                makeExchange("px_conc_1", "GET", "https://concurrent.example.com/items", "concurrent.example.com", 200, concStart),
            ),
        )
        val concEv2 = assertNotNull(
            engine.ingestProxyExchange(
                makeExchange("px_conc_2", "GET", "https://concurrent.example.com/items", "concurrent.example.com", 500, concStart),
            ),
        )
        assertEquals("com.example.CallerA.run(A.kt:10)", concEv1.args["call_stack"])
        assertEquals("thread-A", concEv1.args["thread_name"])
        assertEquals("200", concEv1.args["status"])

        assertEquals("com.example.CallerB.run(B.kt:20)", concEv2.args["call_stack"])
        assertEquals("thread-B", concEv2.args["thread_name"])
        assertEquals("500", concEv2.args["status"])

        val finalReport = assertNotNull(engine.stopTrace())
        val exported = assertNotNull(engine.exportReportJson())
        val roundTrip = json.decodeFromString<SessionReport>(exported)
        assertEquals(finalReport.events.size, roundTrip.events.size)
    }

    @Test
    fun staticServerKeyManagerMatchesOnlyRsaAndRejectsEcAndDsa() {
        val ca = LocalCaGenerator.generateCa(commonName = "KeyManager Test CA")
        val leaf = LocalCaGenerator.issueLeafCertificate(ca, "example.com")
        val km = DynamicCertificateProvider.StaticServerKeyManager(
            privateKey = leaf.privateKey,
            certificateChain = arrayOf(leaf.certificate, ca.certificate),
        )

        // Must reject non-RSA key types so Android Conscrypt / TLS 1.2+ doesn't attempt ECDSA with an RSA key.
        for (unsupported in listOf("EC", "EC_EC", "DSA", "DH_RSA", "", null)) {
            assertNull(km.getServerAliases(unsupported, null), "getServerAliases should be null for $unsupported")
            assertNull(km.chooseServerAlias(unsupported, null, null), "chooseServerAlias should be null for $unsupported")
            assertNull(km.chooseEngineServerAlias(unsupported, null, null), "chooseEngineServerAlias should be null for $unsupported")
        }

        // Must serve alias for RSA and RSASSA-PSS.
        for (supported in listOf("RSA", "rsa", "RSASSA-PSS")) {
            val aliases = assertNotNull(km.getServerAliases(supported, null))
            assertEquals(listOf(DynamicCertificateProvider.StaticServerKeyManager.SERVER_ALIAS), aliases.toList())
            assertEquals(
                DynamicCertificateProvider.StaticServerKeyManager.SERVER_ALIAS,
                km.chooseServerAlias(supported, null, null),
            )
            assertEquals(
                DynamicCertificateProvider.StaticServerKeyManager.SERVER_ALIAS,
                km.chooseEngineServerAlias(supported, null, null),
            )
        }
    }

    @Test
    fun liveCaReplacementWhileProxyRunningUsesNewCaAfterInvalidateCertificateCache() {
        val ca1 = LocalCaGenerator.generateCa(commonName = "Proxy CA v1")
        val ca2 = LocalCaGenerator.generateCa(commonName = "Proxy CA v2")
        val originCa = LocalCaGenerator.generateCa(commonName = "Origin CA")

        val originSslCtx = buildServerSslContext(originCa, "127.0.0.1")
        val upstreamTrustCtx = buildClientSslContextTrusting(originCa.certificate)
        val clientTrustCa1 = buildClientSslContextTrusting(ca1.certificate)
        val clientTrustCa2 = buildClientSslContextTrusting(ca2.certificate)

        val originServer = originSslCtx.serverSocketFactory.createServerSocket(
            0,
            50,
            InetAddress.getByName("127.0.0.1"),
        ) as SSLServerSocket
        val originPort = originServer.localPort
        startOriginServer(originServer) { sock ->
            val inp = BufferedInputStream(sock.getInputStream())
            val out = sock.getOutputStream()
            HttpWireCodec.readRequestHead(inp) ?: return@startOriginServer
            val resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
            out.write(resp.toByteArray(Charsets.ISO_8859_1))
            out.flush()
        }

        val activeCa = AtomicReference(ca1)
        val proxy = LocalHttpProxy(
            caProvider = { activeCa.get() },
            upstreamSslSocketFactoryProvider = { upstreamTrustCtx.socketFactory },
        )
        // Start with explicit caOverride = ca1, then replace CA in provider and call invalidateCertificateCache().
        val proxyPort = proxy.start(ca1, port = 0).getOrThrow()

        fun performHttpsCheck(clientTrust: SSLContext, expectedSigner: LocalCaMaterial) {
            Socket("127.0.0.1", proxyPort).use { raw ->
                raw.soTimeout = 5_000
                raw.getOutputStream().write(
                    "CONNECT 127.0.0.1:$originPort HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\n\r\n"
                        .toByteArray(Charsets.ISO_8859_1),
                )
                raw.getOutputStream().flush()
                assertEquals(200, HttpWireCodec.readResponseHead(raw.getInputStream())!!.statusCode)

                val tls = clientTrust.socketFactory.createSocket(raw, "127.0.0.1", originPort, true) as SSLSocket
                tls.startHandshake()
                val peerLeaf = tls.session.peerCertificates[0] as X509Certificate
                peerLeaf.verify(expectedSigner.certificate.publicKey)

                val res = sendRawRequestAndReadResponse(
                    "GET",
                    "GET /check HTTP/1.1\r\nHost: 127.0.0.1:$originPort\r\nConnection: close\r\n\r\n",
                    BufferedInputStream(tls.getInputStream()),
                    tls.getOutputStream(),
                )
                assertEquals(200, res.head.statusCode)
                assertEquals("ok", String(res.body, Charsets.UTF_8))
                tls.close()
            }
        }

        try {
            performHttpsCheck(clientTrustCa1, ca1)

            // Replace CA live without restarting proxy.
            activeCa.set(ca2)
            proxy.invalidateCertificateCache()

            performHttpsCheck(clientTrustCa2, ca2)
        } finally {
            proxy.stop()
            originServer.close()
        }
    }

    @Test
    fun startWithInvalidPortWhileRunningPreservesRunningStateAndStopZerosActiveConnections() {
        val ca = LocalCaGenerator.generateCa(commonName = "Lifecycle CA")
        val proxy = LocalHttpProxy(caProvider = { ca })
        val boundPort = proxy.start(port = 0).getOrThrow()

        try {
            assertEquals(ProxyStatus.RUNNING, proxy.state.value.status)
            assertEquals(boundPort, proxy.state.value.port)

            // Calling start(-1) or start(ca, -1) while RUNNING must fail without corrupting state to ERROR.
            assertTrue(proxy.start(-1).isFailure)
            assertEquals(ProxyStatus.RUNNING, proxy.state.value.status)
            assertEquals(boundPort, proxy.state.value.port)
            assertNull(proxy.state.value.lastError)

            assertTrue(proxy.start(ca, 70_000).isFailure)
            assertEquals(ProxyStatus.RUNNING, proxy.state.value.status)
            assertEquals(boundPort, proxy.state.value.port)
            assertNull(proxy.state.value.lastError)

            // Open an active idle client socket, wait for activeConnections >= 1, then stop() and assert 0.
            Socket("127.0.0.1", boundPort).use { idleClient ->
                val deadline = System.currentTimeMillis() + 2_000L
                while (proxy.state.value.activeConnections < 1 && System.currentTimeMillis() < deadline) {
                    Thread.sleep(10)
                }
                assertTrue(proxy.state.value.activeConnections >= 1)

                proxy.stop()
                assertEquals(ProxyStatus.STOPPED, proxy.state.value.status)
                assertNull(proxy.state.value.port)
                assertEquals(0, proxy.state.value.activeConnections)
                assertNull(proxy.state.value.lastError)
                // Keep idleClient reference live until after stop() assertions
                assertNotNull(idleClient)
            }
        } finally {
            proxy.stop()
        }
    }

    @Test
    fun correlatorNeverCrossMatchesConflictingPathsOnSameHostDeterministicAndConcurrent() {
        // Part 1: Deterministic 2-request same-host distinct-path test (/v1/profile vs /v1/orders).
        var clock = 500_000L
        val correlator = NetworkTraceCorrelator(clockMs = { clock })

        val profileStack = "com.example.ProfileRepo.load(ProfileRepo.kt:11)"
        val ordersStack = "com.example.OrdersRepo.list(OrdersRepo.kt:22)"

        // Hook for /v1/profile arrives first.
        assertNull(
            correlator.recordHookCall(
                HookHttpCallRecord(
                    api = "OkHttp.request",
                    url = "https://api.example.com/v1/profile",
                    host = "api.example.com",
                    method = "GET",
                    callStack = profileStack,
                    threadName = "t-profile",
                    timestampMs = clock,
                ),
            ),
        )

        // Proxy for /v1/orders completes 10ms later (before /v1/orders hook arrives).
        // MUST NOT cross-match with /v1/profile via host fallback!
        clock += 10L
        val ordersProxy = ProxyHttpExchange(
            exchangeId = "px_orders",
            scheme = "https",
            method = "GET",
            url = "https://api.example.com/v1/orders",
            host = "api.example.com",
            port = 443,
            pathAndQuery = "/v1/orders",
            statusCode = 200,
            statusMessage = "OK",
            startedAtEpochMs = clock,
            durationMs = 5L,
            requestHeaders = emptyList(),
            responseHeaders = emptyList(),
            requestContentType = "",
            responseContentType = "",
            requestBodyBytes = 0L,
            responseBodyBytes = 0L,
            requestBodyCaptured = ByteArray(0),
            responseBodyCaptured = ByteArray(0),
        )
        assertNull(
            correlator.correlateProxyExchange(ordersProxy),
            "Conflicting explicit paths on same host must NEVER cross-match",
        )

        // Now /v1/orders hook arrives -> retroactively matches px_orders with ordersStack!
        clock += 10L
        val retroOrders = assertNotNull(
            correlator.recordHookCall(
                HookHttpCallRecord(
                    api = "OkHttp.request",
                    url = "https://api.example.com/v1/orders",
                    host = "api.example.com",
                    method = "GET",
                    callStack = ordersStack,
                    threadName = "t-orders",
                    timestampMs = clock - 5L,
                ),
            ),
        )
        assertEquals("px_orders", retroOrders.exchangeId)
        assertEquals(ordersStack, retroOrders.match.callStack)
        assertEquals("exact", retroOrders.match.confidence)

        // Now /v1/profile proxy completes -> matches profileStack cleanly!
        val profileProxy = ordersProxy.copy(
            exchangeId = "px_profile",
            url = "https://api.example.com/v1/profile",
            pathAndQuery = "/v1/profile",
            startedAtEpochMs = clock,
        )
        val matchedProfile = assertNotNull(correlator.correlateProxyExchange(profileProxy))
        assertEquals(profileStack, matchedProfile.callStack)
        assertEquals("exact", matchedProfile.confidence)

        // Host-only hook (empty url) STILL matches via Priority 5 host fallback within hostFallbackWindowMs.
        clock += 5_000L
        val hostOnlyStack = "com.example.NativeNet.connect(NativeNet.kt:9)"
        correlator.recordHookCall(
            HookHttpCallRecord(
                api = "libc.connect",
                url = "",
                host = "api.example.com",
                method = "",
                callStack = hostOnlyStack,
                threadName = "t-native",
                timestampMs = clock,
            ),
        )
        val hostFallbackMatch = assertNotNull(
            correlator.correlateProxyExchange(
                ordersProxy.copy(
                    exchangeId = "px_host_fallback",
                    url = "https://api.example.com/v1/any",
                    pathAndQuery = "/v1/any",
                    startedAtEpochMs = clock + 100L,
                ),
            ),
        )
        assertEquals(hostOnlyStack, hostFallbackMatch.callStack)
        assertEquals("host", hostFallbackMatch.confidence)

        // Part 2: 16-thread / 128 concurrent same-host distinct-path TraceEngine stress test asserting 0 miscorrelations.
        val transport = StubTransport()
        val engine = TraceEngine(
            transport = transport,
            scriptLoader = { "// stub" },
            checkpointIntervalMs = 0L,
            maxUniqueRows = 1_000,
        )
        engine.startTrace("com.example.stress", AttachMode.SPAWN, setOf(HookProfile.NETWORK)).getOrThrow()
        val cb = assertNotNull(transport.callback)

        val threadCount = 16
        val requestsPerThread = 8
        val totalRequests = threadCount * requestsPerThread
        val startGate = CountDownLatch(1)
        val doneLatch = CountDownLatch(threadCount)
        val pool = Executors.newFixedThreadPool(threadCount)

        try {
            for (t in 0 until threadCount) {
                pool.execute {
                    try {
                        startGate.await(5, TimeUnit.SECONDS)
                        for (i in 0 until requestsPerThread) {
                            val reqTag = "t${t}_r${i}"
                            val path = "/v1/worker/$reqTag"
                            val url = "https://api.concurrent.test$path"
                            val expectedStack = "com.example.Worker$t.call_$reqTag(Worker$t.kt:${100 + i})"
                            val tsMs = System.currentTimeMillis()
                            val hookJson = """
                                {
                                  "type": "send",
                                  "payload": {
                                    "kind": "event",
                                    "category": "network",
                                    "api": "OkHttp.request",
                                    "args": {
                                      "url": "$url",
                                      "host": "api.concurrent.test",
                                      "method": "GET",
                                      "call_stack": "$expectedStack",
                                      "thread_name": "worker-$t",
                                      "req_ts_ms": "$tsMs"
                                    }
                                  }
                                }
                            """.trimIndent()
                            val exchange = ProxyHttpExchange(
                                exchangeId = "px_$reqTag",
                                scheme = "https",
                                method = "GET",
                                url = url,
                                host = "api.concurrent.test",
                                port = 443,
                                pathAndQuery = path,
                                statusCode = 200,
                                statusMessage = "OK",
                                startedAtEpochMs = tsMs,
                                durationMs = 5L,
                                requestHeaders = listOf("Host" to "api.concurrent.test"),
                                responseHeaders = emptyList(),
                                requestContentType = "",
                                responseContentType = "",
                                requestBodyBytes = 0L,
                                responseBodyBytes = 0L,
                                requestBodyCaptured = ByteArray(0),
                                responseBodyCaptured = ByteArray(0),
                            )

                            // Alternate hook-first and proxy-first across concurrent threads.
                            if ((t + i) % 2 == 0) {
                                cb.onScriptMessage(hookJson)
                                engine.ingestProxyExchange(exchange)
                            } else {
                                engine.ingestProxyExchange(exchange)
                                cb.onScriptMessage(hookJson)
                            }
                        }
                    } finally {
                        doneLatch.countDown()
                    }
                }
            }

            startGate.countDown()
            assertTrue(doneLatch.await(15, TimeUnit.SECONDS), "Concurrent correlation stress test timed out")
        } finally {
            pool.shutdownNow()
        }

        val report = assertNotNull(engine.stopTrace())
        val proxyEvents = report.events.filter { it.api == "Proxy.https" }
        assertEquals(totalRequests, proxyEvents.size)

        var miscorrelated = 0
        for (ev in proxyEvents) {
            val exId = assertNotNull(ev.args["proxy_exchange_id"])
            val reqTag = exId.removePrefix("px_")
            val actualStack = ev.args["call_stack"]
            assertNotNull(actualStack, "Missing call_stack for $exId")
            if (!actualStack.contains("call_$reqTag(")) {
                miscorrelated += 1
            }
        }
        assertEquals(0, miscorrelated, "Expected zero miscorrelated stacks across $totalRequests concurrent same-host requests")
    }

    @Test
    fun parsePlainHttpTargetAndNormalizeUrlHandleUnescapedQueryCharacters() {
        val rawUrl = "http://Example.COM:8080/search?filter=a|b&arr[0]=x"
        val head = HttpRequestHead(
            method = "GET",
            target = rawUrl,
            version = "HTTP/1.1",
            headers = listOf("Host" to "Example.COM:8080"),
        )
        val parsed = HttpWireCodec.parsePlainHttpTarget(head)
        assertEquals("http", parsed.scheme)
        assertEquals("Example.COM", parsed.host)
        assertEquals(8080, parsed.port)
        assertEquals("/search?filter=a|b&arr[0]=x", parsed.pathAndQuery)

        val normalized = NetworkTraceCorrelator.normalizeUrl(rawUrl)
        assertEquals("http://example.com:8080/search?filter=a|b&arr[0]=x", normalized)
        val (host, path) = NetworkTraceCorrelator.extractHostAndPath(normalized)
        assertEquals("example.com", host)
        assertEquals("/search", path)
    }

    @Test
    fun failedConnectEmitsProxyExchangeWithErrorDetail() {
        val ca = LocalCaGenerator.generateCa(commonName = "Failed Connect Test CA")
        val exchanges = java.util.Collections.synchronizedList(mutableListOf<ProxyHttpExchange>())
        val closedPort = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { it.localPort }

        val proxy = LocalHttpProxy(
            caProvider = { ca },
            onExchange = { exchanges.add(it) },
            connectTimeoutMs = 1_500,
        )
        val proxyPort = proxy.start(port = 0).getOrThrow()
        try {
            Socket("127.0.0.1", proxyPort).use { client ->
                client.soTimeout = 5_000
                val out = client.getOutputStream()
                out.write("CONNECT 127.0.0.1:$closedPort HTTP/1.1\r\nHost: 127.0.0.1:$closedPort\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
                out.flush()
                val resp = HttpWireCodec.readResponseHead(client.getInputStream())!!
                assertEquals(502, resp.statusCode)
            }
            val ex = exchanges.firstOrNull { it.method == "CONNECT" && it.port == closedPort }
            assertNotNull(ex, "Expected failed CONNECT exchange to be emitted")
            assertEquals(502, ex.statusCode)
            assertTrue(!ex.error.isNullOrBlank() && ex.error!!.contains("Upstream connect failed"))
        } finally {
            proxy.stop()
        }
    }
}
