package com.fridascope.engine.proxy

import com.fridascope.engine.ssl.LocalCaGenerator
import com.fridascope.engine.ssl.LocalCaMaterial
import com.fridascope.engine.text.EngineLogger
import com.fridascope.engine.text.TextBounds
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.security.SecureRandom
import java.util.Collections
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

enum class ProxyStatus {
    STOPPED,
    RUNNING,
    ERROR,
}

data class ProxySnapshot(
    val status: ProxyStatus = ProxyStatus.STOPPED,
    val port: Int? = null,
    val activeConnections: Int = 0,
    val capturedCount: Long = 0L,
    val lastError: String? = null,
)

typealias ProxyState = ProxySnapshot

/**
 * Loopback-only (`127.0.0.1`) HTTP/1.x and HTTPS (`CONNECT` MITM) inspection proxy
 * backed by a managed [LocalCaMaterial] and [DynamicCertificateProvider].
 */
class LocalHttpProxy(
    private val caProvider: () -> LocalCaMaterial?,
    private val onExchange: (ProxyHttpExchange) -> Unit = {},
    private val upstreamSocketFactory: () -> Socket = { Socket() },
    private val upstreamSslSocketFactoryProvider: () -> SSLSocketFactory = {
        SSLSocketFactory.getDefault() as SSLSocketFactory
    },
    private val captureBodiesProvider: () -> Boolean = { true },
    private val logger: EngineLogger = EngineLogger(),
    private val connectTimeoutMs: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    private val readTimeoutMs: Int = DEFAULT_READ_TIMEOUT_MS,
    private val clockMs: () -> Long = System::currentTimeMillis,
) : AutoCloseable {

    private val certProvider = DynamicCertificateProvider()
    private val lifecycleLock = Any()
    private val running = AtomicBoolean(false)
    private val activeConnections = AtomicInteger(0)
    private val capturedCount = AtomicLong(0L)
    private val exchangeSequence = AtomicLong(0L)
    private val workerSequence = AtomicInteger(0)
    private val random = SecureRandom()
    private val activeSockets: MutableSet<Socket> = Collections.newSetFromMap(ConcurrentHashMap())

    private val _state = MutableStateFlow(ProxySnapshot())
    val state: StateFlow<ProxySnapshot> = _state.asStateFlow()

    @Volatile
    private var serverSocket: ServerSocket? = null

    @Volatile
    private var boundPort: Int? = null

    @Volatile
    private var acceptThread: Thread? = null

    @Volatile
    private var workerExecutor: ExecutorService? = null

    @Volatile
    private var caOverride: LocalCaMaterial? = null

    val listeningPort: Int?
        get() = boundPort

    fun start(ca: LocalCaMaterial, port: Int = DEFAULT_PORT): Result<Int> =
        startInternal(port = port, overrideCa = ca, applyOverride = true)

    fun start(port: Int = DEFAULT_PORT): Result<Int> =
        startInternal(port = port, overrideCa = null, applyOverride = false)

    private fun startInternal(
        port: Int,
        overrideCa: LocalCaMaterial?,
        applyOverride: Boolean,
    ): Result<Int> = runCatching {
        require(port in 0..65535) { "Proxy port must be in 0..65535, got $port" }
        synchronized(lifecycleLock) {
            if (running.get()) {
                val existingPort = boundPort
                if (existingPort != null) {
                    return@runCatching existingPort
                }
            }

            if (applyOverride) {
                caOverride = overrideCa
                certProvider.clear()
            }

            val loopback = InetAddress.getByName("127.0.0.1")
            val server = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(loopback, port), 128)
            }
            val actualPort = server.localPort

            val executor = ThreadPoolExecutor(
                4,
                MAX_WORKER_THREADS,
                30L,
                TimeUnit.SECONDS,
                LinkedBlockingQueue(MAX_QUEUED_CONNECTIONS),
                ThreadFactory { runnable ->
                    Thread(runnable, "fridascope-proxy-worker-${workerSequence.incrementAndGet()}").apply {
                        isDaemon = true
                    }
                },
            ).apply {
                allowCoreThreadTimeOut(true)
            }

            serverSocket = server
            boundPort = actualPort
            workerExecutor = executor
            capturedCount.set(0L)
            activeConnections.set(0)
            running.set(true)

            val thread = Thread({ acceptLoop(server, actualPort) }, "fridascope-proxy-accept-$actualPort").apply {
                isDaemon = true
                start()
            }
            acceptThread = thread

            logger.info(TAG, "LocalHttpProxy listening on 127.0.0.1:$actualPort")
            publishStateLocked(status = ProxyStatus.RUNNING, port = actualPort, lastError = null)
            actualPort
        }
    }.onFailure { err ->
        val safeErr = TextBounds.truncate(err.message ?: err.javaClass.simpleName, 256)
        logger.error(TAG, "Failed to start LocalHttpProxy on port $port: $safeErr", err)
        synchronized(lifecycleLock) {
            if (!running.get()) {
                if (applyOverride) {
                    caOverride = null
                }
                publishStateLocked(status = ProxyStatus.ERROR, port = null, lastError = safeErr)
            }
        }
    }

    fun stop() {
        val serverToClose: ServerSocket?
        val executorToStop: ExecutorService?
        val acceptToJoin: Thread?
        synchronized(lifecycleLock) {
            running.set(false)
            serverToClose = serverSocket
            serverSocket = null
            boundPort = null
            executorToStop = workerExecutor
            workerExecutor = null
            acceptToJoin = acceptThread
            acceptThread = null
            caOverride = null
            certProvider.clear()
            _state.value = ProxySnapshot(
                status = ProxyStatus.STOPPED,
                port = null,
                activeConnections = 0,
                capturedCount = capturedCount.get(),
                lastError = null,
            )
        }

        runCatching { serverToClose?.close() }
        closeAllActiveSockets()
        if (executorToStop != null) {
            runCatching {
                executorToStop.shutdownNow()
                executorToStop.awaitTermination(1_500L, TimeUnit.MILLISECONDS)
            }
        }
        if (acceptToJoin != null && acceptToJoin !== Thread.currentThread()) {
            runCatching { acceptToJoin.join(1_000L) }
        }
        logger.info(TAG, "LocalHttpProxy stopped")
    }

    override fun close() {
        stop()
    }

    fun invalidateCertificateCache(updatedCa: LocalCaMaterial? = null) {
        synchronized(lifecycleLock) {
            caOverride = updatedCa
            certProvider.clear()
        }
    }

    private fun acceptLoop(server: ServerSocket, listenPort: Int) {
        while (running.get() && !server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: SocketException) {
                if (!running.get()) break
                continue
            } catch (err: IOException) {
                if (!running.get()) break
                logger.warn(TAG, "Accept error on port $listenPort: ${err.message}")
                continue
            }

            val executor = workerExecutor
            if (!running.get() || executor == null || executor.isShutdown) {
                runCatching { client.close() }
                break
            }

            try {
                executor.execute { handleClientConnection(client, listenPort) }
            } catch (_: RejectedExecutionException) {
                runCatching {
                    writeSimpleErrorResponse(client.getOutputStream(), 503, "Service Unavailable")
                }
                runCatching { client.close() }
            }
        }
    }

    private fun handleClientConnection(clientSocket: Socket, listenPort: Int) {
        activeSockets.add(clientSocket)
        activeConnections.incrementAndGet()
        refreshActiveState()

        var upstreamTarget: Pair<String, Int>? = null
        var upstreamSocket: Socket? = null
        var upstreamIn: BufferedInputStream? = null
        var upstreamOut: OutputStream? = null

        fun closePlainUpstream() {
            upstreamSocket?.let { sock ->
                activeSockets.remove(sock)
                runCatching { sock.close() }
            }
            upstreamSocket = null
            upstreamIn = null
            upstreamOut = null
            upstreamTarget = null
        }

        try {
            clientSocket.soTimeout = readTimeoutMs
            clientSocket.tcpNoDelay = true

            // Read first request head directly from raw stream so a CONNECT tunnel never
            // risks BufferedInputStream over-reading past the header terminator.
            val rawClientIn = clientSocket.getInputStream()
            val clientOut = clientSocket.getOutputStream()
            val firstHead = HttpWireCodec.readRequestHead(rawClientIn) ?: return

            if (firstHead.method.equals("CONNECT", ignoreCase = true)) {
                handleConnectTunnel(clientSocket, clientOut, firstHead, listenPort)
                return
            }

            // Plain HTTP loop (may serve multiple requests over a keep-alive connection,
            // including requests to DIFFERENT (host, port) targets!).
            val bufferedClientIn = BufferedInputStream(rawClientIn, 8192)
            var nextHead: HttpRequestHead? = firstHead

            while (running.get() && nextHead != null) {
                val head = nextHead
                nextHead = null

                if (head.method.equals("CONNECT", ignoreCase = true)) {
                    closePlainUpstream()
                    handleConnectTunnel(clientSocket, clientOut, head, listenPort)
                    return
                }

                val target = try {
                    HttpWireCodec.parsePlainHttpTarget(head)
                } catch (err: IOException) {
                    writeSimpleErrorResponse(clientOut, 400, "Bad Request")
                    return
                }

                if (isSelfLoopTarget(target.host, target.port, listenPort)) {
                    writeSimpleErrorResponse(clientOut, 508, "Loop Detected")
                    return
                }

                val desiredTarget = target.host.lowercase(Locale.US) to target.port
                // Multi-host keep-alive safety: NEVER reuse an upstream socket for a different (host, port).
                if (upstreamTarget != desiredTarget || upstreamSocket == null || upstreamSocket!!.isClosed) {
                    closePlainUpstream()
                    val opened = try {
                        openUpstreamTcpSocket(target.host, target.port)
                    } catch (err: SocketTimeoutException) {
                        emitFailedExchange(
                            scheme = target.scheme,
                            method = head.method,
                            host = target.host,
                            port = target.port,
                            pathAndQuery = target.pathAndQuery,
                            statusCode = 504,
                            statusMessage = "Gateway Timeout",
                            requestHeaders = head.headers,
                            error = "Upstream connect timeout: ${err.message ?: err.javaClass.simpleName}",
                        )
                        writeSimpleErrorResponse(clientOut, 504, "Gateway Timeout")
                        return
                    } catch (err: IOException) {
                        emitFailedExchange(
                            scheme = target.scheme,
                            method = head.method,
                            host = target.host,
                            port = target.port,
                            pathAndQuery = target.pathAndQuery,
                            statusCode = 502,
                            statusMessage = "Bad Gateway",
                            requestHeaders = head.headers,
                            error = "Upstream connect failed: ${err.message ?: err.javaClass.simpleName}",
                        )
                        writeSimpleErrorResponse(clientOut, 502, "Bad Gateway")
                        return
                    }
                    activeSockets.add(opened)
                    upstreamSocket = opened
                    upstreamIn = BufferedInputStream(opened.getInputStream(), 8192)
                    upstreamOut = opened.getOutputStream()
                    upstreamTarget = desiredTarget
                }

                val strippedHeaders = HttpWireCodec.stripProxyHopHeaders(head.headers)
                val forwardedHeaders = HttpWireCodec.ensureHostHeader(
                    headers = strippedHeaders,
                    host = target.host,
                    port = target.port,
                    scheme = target.scheme,
                )
                val forwardedHead = head.copy(
                    target = target.pathAndQuery,
                    headers = forwardedHeaders,
                )

                val outcome = executeHttpExchange(
                    scheme = target.scheme,
                    host = target.host,
                    port = target.port,
                    pathAndQuery = target.pathAndQuery,
                    canonicalUrl = target.canonicalUrl,
                    clientHead = head,
                    forwardedHead = forwardedHead,
                    clientIn = bufferedClientIn,
                    clientOut = clientOut,
                    upstreamIn = upstreamIn!!,
                    upstreamOut = upstreamOut!!,
                )

                when (outcome) {
                    ExchangeOutcome.UPGRADED_101 -> {
                        HttpWireCodec.pipeBidirectional(
                            socketA = clientSocket,
                            inA = bufferedClientIn,
                            outA = clientOut,
                            socketB = upstreamSocket!!,
                            inB = upstreamIn!!,
                            outB = upstreamOut!!,
                        )
                        return
                    }
                    ExchangeOutcome.CLOSE -> return
                    ExchangeOutcome.KEEP_ALIVE -> {
                        nextHead = try {
                            HttpWireCodec.readRequestHead(bufferedClientIn)
                        } catch (_: SocketTimeoutException) {
                            null
                        } catch (_: IOException) {
                            null
                        }
                    }
                }
            }
        } catch (_: SocketTimeoutException) {
            // Idle timeout on keep-alive connection.
        } catch (_: SocketException) {
            // Client or upstream reset/closed connection.
        } catch (err: IOException) {
            if (running.get()) {
                logger.warn(TAG, "Proxy connection I/O error: ${err.message}")
            }
        } finally {
            closePlainUpstream()
            activeSockets.remove(clientSocket)
            runCatching { clientSocket.close() }
            activeConnections.decrementAndGet()
            refreshActiveState()
        }
    }

    private fun handleConnectTunnel(
        clientSocket: Socket,
        clientOut: OutputStream,
        connectHead: HttpRequestHead,
        listenPort: Int,
    ) {
        val (host, port) = try {
            HttpWireCodec.parseAuthority(connectHead.target, defaultPort = 443)
        } catch (_: IOException) {
            writeSimpleErrorResponse(clientOut, 400, "Bad Request")
            return
        }

        if (isSelfLoopTarget(host, port, listenPort)) {
            emitFailedExchange(
                scheme = "https",
                method = "CONNECT",
                host = host,
                port = port,
                pathAndQuery = "/",
                statusCode = 508,
                statusMessage = "Loop Detected",
                requestHeaders = connectHead.headers,
                error = "Self-loop CONNECT rejected for $host:$port",
            )
            writeSimpleErrorResponse(clientOut, 508, "Loop Detected")
            return
        }

        val ca = effectiveCa()
        if (ca == null) {
            emitFailedExchange(
                scheme = "https",
                method = "CONNECT",
                host = host,
                port = port,
                pathAndQuery = "/",
                statusCode = 503,
                statusMessage = "Service Unavailable",
                requestHeaders = connectHead.headers,
                error = "Local CA unavailable for HTTPS CONNECT",
            )
            writeSimpleErrorResponse(clientOut, 503, "Service Unavailable")
            return
        }

        val tunnelStartedMs = clockMs()
        val tunnelStartNanos = System.nanoTime()
        var clientHandshakeCompleted = false
        var upstreamSsl: SSLSocket? = null
        var clientSsl: SSLSocket? = null
        try {
            val rawUpstream = try {
                openUpstreamTcpSocket(host, port)
            } catch (err: SocketTimeoutException) {
                emitFailedExchange(
                    scheme = "https",
                    method = "CONNECT",
                    host = host,
                    port = port,
                    pathAndQuery = "/",
                    statusCode = 504,
                    statusMessage = "Gateway Timeout",
                    requestHeaders = connectHead.headers,
                    error = "Upstream connect timeout: ${err.message ?: err.javaClass.simpleName}",
                    startedAtMs = tunnelStartedMs,
                    startNanos = tunnelStartNanos,
                )
                writeSimpleErrorResponse(clientOut, 504, "Gateway Timeout")
                return
            } catch (err: IOException) {
                emitFailedExchange(
                    scheme = "https",
                    method = "CONNECT",
                    host = host,
                    port = port,
                    pathAndQuery = "/",
                    statusCode = 502,
                    statusMessage = "Bad Gateway",
                    requestHeaders = connectHead.headers,
                    error = "Upstream connect failed: ${err.message ?: err.javaClass.simpleName}",
                    startedAtMs = tunnelStartedMs,
                    startNanos = tunnelStartNanos,
                )
                writeSimpleErrorResponse(clientOut, 502, "Bad Gateway")
                return
            }

            upstreamSsl = try {
                upgradeUpstreamTls(rawUpstream, host, port)
            } catch (err: IOException) {
                runCatching { rawUpstream.close() }
                val detail = "Upstream TLS handshake failed: ${err.message ?: err.javaClass.simpleName}"
                logger.warn(TAG, "$detail for $host:$port")
                emitFailedExchange(
                    scheme = "https",
                    method = "CONNECT",
                    host = host,
                    port = port,
                    pathAndQuery = "/",
                    statusCode = 502,
                    statusMessage = "Bad Gateway",
                    requestHeaders = connectHead.headers,
                    error = detail,
                    startedAtMs = tunnelStartedMs,
                    startNanos = tunnelStartNanos,
                )
                writeSimpleErrorResponse(clientOut, 502, "Bad Gateway")
                return
            }
            activeSockets.add(upstreamSsl)

            val clientSslContext = certProvider.sslContextForHost(ca, host)

            // Confirm CONNECT tunnel to client before starting client-side TLS handshake.
            clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
            clientOut.flush()

            val wrappedClient = clientSslContext.socketFactory.createSocket(
                clientSocket,
                host,
                port,
                true,
            ) as SSLSocket
            wrappedClient.useClientMode = false
            wrappedClient.soTimeout = readTimeoutMs
            wrappedClient.tcpNoDelay = true
            runCatching {
                val params = wrappedClient.sslParameters
                params.applicationProtocols = arrayOf("http/1.1")
                wrappedClient.sslParameters = params
            }
            activeSockets.add(wrappedClient)
            clientSsl = wrappedClient
            try {
                wrappedClient.startHandshake()
                clientHandshakeCompleted = true
            } catch (err: IOException) {
                val detail = "Client TLS handshake failed: ${err.message ?: err.javaClass.simpleName}"
                logger.warn(TAG, "$detail for $host:$port")
                emitFailedExchange(
                    scheme = "https",
                    method = "CONNECT",
                    host = host,
                    port = port,
                    pathAndQuery = "/",
                    statusCode = 0,
                    statusMessage = "TLS Handshake Failed",
                    requestHeaders = connectHead.headers,
                    error = detail,
                    startedAtMs = tunnelStartedMs,
                    startNanos = tunnelStartNanos,
                )
                return
            }

            val decryptedClientIn = BufferedInputStream(wrappedClient.getInputStream(), 8192)
            val decryptedClientOut = wrappedClient.getOutputStream()
            val upstreamIn = BufferedInputStream(upstreamSsl.getInputStream(), 8192)
            val upstreamOut = upstreamSsl.getOutputStream()

            while (running.get() && !wrappedClient.isClosed && !upstreamSsl.isClosed) {
                val reqHead = try {
                    HttpWireCodec.readRequestHead(decryptedClientIn)
                } catch (_: SocketTimeoutException) {
                    null
                } catch (_: IOException) {
                    null
                } ?: break

                val pathAndQuery = normalizeDecryptedTarget(reqHead.target)
                val effectiveHostHeader = HttpWireCodec.firstHeader(reqHead.headers, "Host")
                val (displayHost, displayPort) = if (!effectiveHostHeader.isNullOrBlank()) {
                    runCatching { HttpWireCodec.parseAuthority(effectiveHostHeader, defaultPort = port) }
                        .getOrDefault(host to port)
                } else {
                    host to port
                }
                val canonicalUrl = HttpWireCodec.buildCanonicalUrl("https", displayHost, displayPort, pathAndQuery)

                val strippedHeaders = HttpWireCodec.stripProxyHopHeaders(reqHead.headers)
                val forwardedHeaders = HttpWireCodec.ensureHostHeader(
                    headers = strippedHeaders,
                    host = displayHost,
                    port = displayPort,
                    scheme = "https",
                )
                val forwardedHead = reqHead.copy(
                    target = pathAndQuery,
                    headers = forwardedHeaders,
                )

                val outcome = executeHttpExchange(
                    scheme = "https",
                    host = displayHost,
                    port = displayPort,
                    pathAndQuery = pathAndQuery,
                    canonicalUrl = canonicalUrl,
                    clientHead = reqHead,
                    forwardedHead = forwardedHead,
                    clientIn = decryptedClientIn,
                    clientOut = decryptedClientOut,
                    upstreamIn = upstreamIn,
                    upstreamOut = upstreamOut,
                )

                when (outcome) {
                    ExchangeOutcome.UPGRADED_101 -> {
                        HttpWireCodec.pipeBidirectional(
                            socketA = wrappedClient,
                            inA = decryptedClientIn,
                            outA = decryptedClientOut,
                            socketB = upstreamSsl,
                            inB = upstreamIn,
                            outB = upstreamOut,
                        )
                        return
                    }
                    ExchangeOutcome.CLOSE -> break
                    ExchangeOutcome.KEEP_ALIVE -> continue
                }
            }
        } catch (_: SocketTimeoutException) {
            // Normal idle timeout on TLS keep-alive tunnel.
        } catch (_: SocketException) {
            // Normal close/reset on TLS tunnel.
        } catch (err: IOException) {
            if (running.get()) {
                val detail = "HTTPS MITM tunnel error: ${err.message ?: err.javaClass.simpleName}"
                logger.warn(TAG, "$detail for $host:$port")
                if (!clientHandshakeCompleted) {
                    emitFailedExchange(
                        scheme = "https",
                        method = "CONNECT",
                        host = host,
                        port = port,
                        pathAndQuery = "/",
                        statusCode = 0,
                        statusMessage = "Tunnel Error",
                        requestHeaders = connectHead.headers,
                        error = detail,
                        startedAtMs = tunnelStartedMs,
                        startNanos = tunnelStartNanos,
                    )
                }
            }
        } finally {
            clientSsl?.let { sock ->
                activeSockets.remove(sock)
                runCatching { sock.close() }
            }
            upstreamSsl?.let { sock ->
                activeSockets.remove(sock)
                runCatching { sock.close() }
            }
        }
    }

    private fun upgradeUpstreamTls(rawUpstream: Socket, host: String, port: Int): SSLSocket {
        val sslFactory = upstreamSslSocketFactoryProvider()
        val sslSocket = sslFactory.createSocket(rawUpstream, host, port, true) as SSLSocket
        sslSocket.soTimeout = readTimeoutMs
        sslSocket.tcpNoDelay = true
        sslSocket.useClientMode = true

        val params = sslSocket.sslParameters
        // Mandatory HTTPS hostname/IP SAN verification on upstream TLS connections.
        params.endpointIdentificationAlgorithm = "HTTPS"
        // Set SNI strictly for DNS hostnames (never IP literals per RFC 6066).
        if (LocalCaGenerator.parseIpAddressLiteral(host) == null) {
            runCatching {
                params.serverNames = listOf(SNIHostName(host))
            }
        }
        runCatching {
            params.applicationProtocols = arrayOf("http/1.1")
        }
        sslSocket.sslParameters = params
        sslSocket.startHandshake()
        return sslSocket
    }

    private fun openUpstreamTcpSocket(host: String, port: Int): Socket {
        val socket = upstreamSocketFactory()
        socket.tcpNoDelay = true
        socket.soTimeout = readTimeoutMs
        socket.connect(InetSocketAddress(host, port), connectTimeoutMs)
        return socket
    }

    private enum class ExchangeOutcome {
        KEEP_ALIVE,
        CLOSE,
        UPGRADED_101,
    }

    private fun executeHttpExchange(
        scheme: String,
        host: String,
        port: Int,
        pathAndQuery: String,
        canonicalUrl: String,
        clientHead: HttpRequestHead,
        forwardedHead: HttpRequestHead,
        clientIn: InputStream,
        clientOut: OutputStream,
        upstreamIn: InputStream,
        upstreamOut: OutputStream,
    ): ExchangeOutcome {
        val startedAtMs = clockMs()
        val startNanos = System.nanoTime()
        val captureLimit = if (captureBodiesProvider()) {
            HttpWireCodec.DEFAULT_MAX_CAPTURE_BYTES
        } else {
            0
        }

        val (reqFraming, reqLength) = HttpWireCodec.determineRequestFraming(forwardedHead)
        val expect100Continue = HttpWireCodec.hasExpect100Continue(forwardedHead) && reqFraming != BodyFraming.NONE

        // Forward request headers to upstream.
        HttpWireCodec.writeRequestHead(upstreamOut, forwardedHead)

        var reqBodyResult = StreamedBodyResult(0L, ByteArray(0), keepAliveSafe = true)
        var finalResponseHead: HttpResponseHead? = null
        var forceClose = false

        if (expect100Continue) {
            // Forward headers first, wait for upstream's 100 Continue OR immediate rejection (e.g. 417/401/413).
            while (true) {
                val respHead = HttpWireCodec.readResponseHead(upstreamIn)
                    ?: throw IOException("Upstream closed before responding to Expect: 100-continue")
                if (respHead.statusCode == 100) {
                    HttpWireCodec.writeResponseHead(clientOut, respHead)
                    // Client may now transmit request body.
                    reqBodyResult = HttpWireCodec.relayBody(
                        framing = reqFraming,
                        contentLength = reqLength,
                        input = clientIn,
                        output = upstreamOut,
                        maxCaptureBytes = captureLimit,
                    )
                    // Read final response head (forwarding any other 1xx except 101).
                    finalResponseHead = readFinalResponseHeadRelayingInterim(upstreamIn, clientOut)
                    break
                } else if (respHead.statusCode in 102..199) {
                    HttpWireCodec.writeResponseHead(clientOut, respHead)
                    continue
                } else {
                    // Upstream rejected Expect: 100-continue (or upgraded). Do NOT block reading client body!
                    finalResponseHead = respHead
                    forceClose = respHead.statusCode != 101
                    break
                }
            }
        } else {
            if (reqFraming != BodyFraming.NONE) {
                reqBodyResult = HttpWireCodec.relayBody(
                    framing = reqFraming,
                    contentLength = reqLength,
                    input = clientIn,
                    output = upstreamOut,
                    maxCaptureBytes = captureLimit,
                )
            }
            finalResponseHead = readFinalResponseHeadRelayingInterim(upstreamIn, clientOut)
        }

        val respHead = finalResponseHead
            ?: throw IOException("Upstream closed connection without sending HTTP response")

        // Forward final response headers to client.
        HttpWireCodec.writeResponseHead(clientOut, respHead)

        if (respHead.statusCode == 101) {
            val durationMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - startNanos).coerceAtLeast(0L))
            emitExchange(
                scheme = scheme,
                host = host,
                port = port,
                pathAndQuery = pathAndQuery,
                canonicalUrl = canonicalUrl,
                requestHead = forwardedHead,
                responseHead = respHead,
                startedAtMs = startedAtMs,
                durationMs = durationMs,
                reqBody = reqBodyResult,
                resBody = StreamedBodyResult(0L, ByteArray(0), keepAliveSafe = false),
            )
            return ExchangeOutcome.UPGRADED_101
        }

        val (resFraming, resLength) = HttpWireCodec.determineResponseFraming(forwardedHead.method, respHead)
        val resBodyResult = HttpWireCodec.relayBody(
            framing = resFraming,
            contentLength = resLength,
            input = upstreamIn,
            output = clientOut,
            maxCaptureBytes = captureLimit,
        )

        val durationMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - startNanos).coerceAtLeast(0L))
        emitExchange(
            scheme = scheme,
            host = host,
            port = port,
            pathAndQuery = pathAndQuery,
            canonicalUrl = canonicalUrl,
            requestHead = forwardedHead,
            responseHead = respHead,
            startedAtMs = startedAtMs,
            durationMs = durationMs,
            reqBody = reqBodyResult,
            resBody = resBodyResult,
        )

        val keepAliveSafe = !forceClose && reqBodyResult.keepAliveSafe && resBodyResult.keepAliveSafe
        val shouldClose = HttpWireCodec.shouldCloseAfterExchange(clientHead, respHead, keepAliveSafe)
        return if (shouldClose) ExchangeOutcome.CLOSE else ExchangeOutcome.KEEP_ALIVE
    }

    private fun readFinalResponseHeadRelayingInterim(
        upstreamIn: InputStream,
        clientOut: OutputStream,
    ): HttpResponseHead {
        while (true) {
            val head = HttpWireCodec.readResponseHead(upstreamIn)
                ?: throw IOException("Upstream closed connection while awaiting HTTP response")
            if (head.statusCode in 100..199 && head.statusCode != 101) {
                HttpWireCodec.writeResponseHead(clientOut, head)
                continue
            }
            return head
        }
    }

    private fun emitExchange(
        scheme: String,
        host: String,
        port: Int,
        pathAndQuery: String,
        canonicalUrl: String,
        requestHead: HttpRequestHead,
        responseHead: HttpResponseHead,
        startedAtMs: Long,
        durationMs: Long,
        reqBody: StreamedBodyResult,
        resBody: StreamedBodyResult,
    ) {
        val exchangeId = "px_${exchangeSequence.incrementAndGet()}_${Integer.toHexString(random.nextInt())}"
        val exchange = ProxyHttpExchange(
            exchangeId = exchangeId,
            scheme = scheme,
            method = requestHead.method,
            url = canonicalUrl,
            host = host,
            port = port,
            pathAndQuery = pathAndQuery,
            statusCode = responseHead.statusCode,
            statusMessage = responseHead.statusMessage,
            startedAtEpochMs = startedAtMs,
            durationMs = durationMs,
            requestHeaders = requestHead.headers,
            responseHeaders = responseHead.headers,
            requestContentType = HttpWireCodec.firstHeader(requestHead.headers, "Content-Type").orEmpty(),
            responseContentType = HttpWireCodec.firstHeader(responseHead.headers, "Content-Type").orEmpty(),
            requestBodyBytes = reqBody.totalPayloadBytes,
            responseBodyBytes = resBody.totalPayloadBytes,
            requestBodyCaptured = reqBody.capturedBytes,
            responseBodyCaptured = resBody.capturedBytes,
            correlationId = HttpWireCodec.firstHeader(requestHead.headers, "X-FridaScope-Correlation-Id"),
        )
        capturedCount.incrementAndGet()
        refreshActiveState()
        runCatching { onExchange(exchange) }.onFailure { err ->
            logger.warn(TAG, "onExchange callback threw: ${err.message}")
        }
    }

    private fun emitFailedExchange(
        scheme: String,
        method: String,
        host: String,
        port: Int,
        pathAndQuery: String,
        statusCode: Int,
        statusMessage: String,
        requestHeaders: List<Pair<String, String>>,
        error: String,
        startedAtMs: Long = clockMs(),
        startNanos: Long = System.nanoTime(),
    ) {
        val exchangeId = "px_${exchangeSequence.incrementAndGet()}_${Integer.toHexString(random.nextInt())}"
        val durationMs = TimeUnit.NANOSECONDS.toMillis((System.nanoTime() - startNanos).coerceAtLeast(0L))
        val exchange = ProxyHttpExchange(
            exchangeId = exchangeId,
            scheme = scheme,
            method = method,
            url = HttpWireCodec.buildCanonicalUrl(scheme, host, port, pathAndQuery),
            host = host,
            port = port,
            pathAndQuery = pathAndQuery,
            statusCode = statusCode,
            statusMessage = statusMessage,
            startedAtEpochMs = startedAtMs,
            durationMs = durationMs,
            requestHeaders = requestHeaders,
            responseHeaders = emptyList(),
            requestContentType = HttpWireCodec.firstHeader(requestHeaders, "Content-Type").orEmpty(),
            responseContentType = "",
            requestBodyBytes = 0L,
            responseBodyBytes = 0L,
            requestBodyCaptured = ByteArray(0),
            responseBodyCaptured = ByteArray(0),
            error = TextBounds.truncate(error, 256),
            correlationId = HttpWireCodec.firstHeader(requestHeaders, "X-FridaScope-Correlation-Id"),
        )
        capturedCount.incrementAndGet()
        refreshActiveState()
        runCatching { onExchange(exchange) }.onFailure { err ->
            logger.warn(TAG, "onExchange callback threw: ${err.message}")
        }
    }

    private fun normalizeDecryptedTarget(rawTarget: String): String {
        val trimmed = rawTarget.trim()
        if (trimmed.isEmpty()) return "/"
        if (trimmed == "*") return "*"
        if (trimmed.startsWith("/")) return trimmed
        if (trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        ) {
            return runCatching {
                HttpWireCodec.parseAbsoluteUrlParts(trimmed).pathAndQuery
            }.getOrDefault("/")
        }
        return "/$trimmed"
    }

    private fun effectiveCa(): LocalCaMaterial? = caOverride ?: caProvider()

    private fun writeSimpleErrorResponse(output: OutputStream, statusCode: Int, reason: String) {
        val response = "HTTP/1.1 $statusCode $reason\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        runCatching {
            output.write(response.toByteArray(Charsets.ISO_8859_1))
            output.flush()
        }
    }

    private fun closeAllActiveSockets() {
        val snapshot = activeSockets.toList()
        activeSockets.clear()
        for (sock in snapshot) {
            runCatching { sock.close() }
        }
    }

    private fun publishStateLocked(status: ProxyStatus, port: Int?, lastError: String?) {
        _state.value = ProxySnapshot(
            status = status,
            port = port,
            activeConnections = activeConnections.get().coerceAtLeast(0),
            capturedCount = capturedCount.get(),
            lastError = lastError,
        )
    }

    private fun refreshActiveState() {
        _state.update { current ->
            if (current.status == ProxyStatus.RUNNING && running.get()) {
                current.copy(
                    activeConnections = activeConnections.get().coerceAtLeast(0),
                    capturedCount = capturedCount.get(),
                )
            } else {
                current
            }
        }
    }

    companion object {
        const val DEFAULT_PORT: Int = 8888
        const val DEFAULT_CONNECT_TIMEOUT_MS: Int = 10_000
        const val DEFAULT_READ_TIMEOUT_MS: Int = 30_000
        private const val MAX_WORKER_THREADS: Int = 64
        private const val MAX_QUEUED_CONNECTIONS: Int = 128
        private const val TAG = "LocalHttpProxy"

        internal fun isSelfLoopTarget(host: String, port: Int, boundPort: Int): Boolean {
            if (port != boundPort) return false
            val normalized = host.trim()
                .removePrefix("[")
                .removeSuffix("]")
                .lowercase(Locale.US)
            return normalized == "127.0.0.1" ||
                normalized == "localhost" ||
                normalized == "::1" ||
                normalized == "0:0:0:0:0:0:0:1" ||
                normalized == "0.0.0.0"
        }
    }
}
