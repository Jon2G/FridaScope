package com.fridascope.fixture

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.location.LocationManager
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import java.io.BufferedReader
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class MainActivity : Activity() {
    private val executor = Executors.newCachedThreadPool()
    private val mainHandler = Handler(Looper.getMainLooper())
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var serverPort: Int = 0
    private lateinit var statusView: TextView
    private lateinit var scrollView: ScrollView
    private val uiPingCounter = AtomicInteger(0)

    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics,
    ).toInt()

    private fun updateStatus(text: CharSequence) {
        statusView.text = text
        scrollView.post { scrollView.scrollTo(0, 0) }
    }

    private fun styledButton(label: String, primary: Boolean = false, onClick: Button.() -> Unit): Button {
        val bg = GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = dp(10).toFloat()
            if (primary) {
                setColor(Color.parseColor("#00C853"))
            } else {
                setColor(Color.parseColor("#18222B"))
                setStroke(dp(1), Color.parseColor("#2A3947"))
            }
        }
        return Button(this).apply {
            text = label
            isAllCaps = false
            textSize = 14f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            setTextColor(if (primary) Color.parseColor("#07140C") else Color.parseColor("#E6EDF3"))
            background = bg
            gravity = Gravity.CENTER_VERTICAL or Gravity.START
            setPadding(dp(16), dp(12), dp(16), dp(12))
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(8)
            }
            setOnClickListener { onClick() }
        }
    }

    private fun sectionLabel(title: String): TextView = TextView(this).apply {
        text = title.uppercase()
        textSize = 11f
        letterSpacing = 0.08f
        typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
        setTextColor(Color.parseColor("#7D91A4"))
        setPadding(dp(2), dp(12), dp(2), dp(6))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        actionBar?.hide()
        window.statusBarColor = Color.parseColor("#0B1014")
        window.navigationBarColor = Color.parseColor("#0B1014")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            window.decorView.systemUiVisibility = 0
        }

        val headerTitle = TextView(this).apply {
            text = "FridaScope Fixture"
            textSize = 24f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            setTextColor(Color.parseColor("#00E676"))
        }

        val headerSubtitle = TextView(this).apply {
            text = "v0.4.0 · Offline diagnostic app · com.fridascope.fixture"
            textSize = 12f
            setTextColor(Color.parseColor("#8FA3B5"))
            setPadding(0, dp(2), 0, dp(14))
        }

        statusView = TextView(this).apply {
            text = "FridaScope Fixture Ready"
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setLineSpacing(dp(2).toFloat(), 1.0f)
            setTextColor(Color.parseColor("#DCE6EF"))
            setPadding(dp(14), dp(12), dp(14), dp(12))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(12).toFloat()
                setColor(Color.parseColor("#131B22"))
                setStroke(dp(1), Color.parseColor("#243341"))
            }
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT,
            ).apply {
                bottomMargin = dp(8)
            }
        }

        val networkSuiteButton = styledButton("Run High-Detail Network Suite (14 Samples)", primary = true) {
            runNetworkSampleSuite()
        }
        val fullFixtureButton = styledButton("Run Full 6-Category + Probe Fixture") {
            runFullFixture()
        }
        val rootGuardedButton = styledButton("Run Root-Guarded App Check") {
            runRootGuardedFlow()
        }
        val canarySuiteButton = styledButton("Run Phase 3 Canary Suite") {
            runPhase3CanarySuite()
        }
        val burstButton = styledButton("Run 2,000-Call Burst Test") {
            runBurstTest(DEFAULT_BURST_COUNT)
        }
        val smokeButton = styledButton("Trigger 5x HTTP + Lifecycle Smoke") {
            runSmokeBatch(5)
        }
        val secondActivityButton = styledButton("Open SecondActivity") {
            startActivity(Intent(this@MainActivity, SecondActivity::class.java))
        }
        val uiPingButton = styledButton("Verify UI Responsive (Ping #0)") {
            val count = uiPingCounter.incrementAndGet()
            text = "Verify UI Responsive (Ping #$count)"
        }

        val baseH = dp(16)
        val baseV = dp(12)
        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B1014"))
            setPadding(baseH, baseV, baseH, baseV + dp(16))
            addView(headerTitle)
            addView(headerSubtitle)
            addView(statusView)
            addView(sectionLabel("Diagnostic Suites"))
            addView(networkSuiteButton)
            addView(fullFixtureButton)
            addView(rootGuardedButton)
            addView(canarySuiteButton)
            addView(sectionLabel("Stress & Navigation"))
            addView(burstButton)
            addView(smokeButton)
            addView(secondActivityButton)
            addView(uiPingButton)
        }

        scrollView = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0B1014"))
            isFillViewport = true
            clipToPadding = false
            addView(container)
        }
        applyEdgeToEdgeInsets(scrollView, container, baseH, baseV)
        setContentView(scrollView)

        startLoopbackEchoServer()
        handleIntent(intent)
    }

    private fun applyEdgeToEdgeInsets(root: View, content: View, baseH: Int, baseV: Int) {
        root.setOnApplyWindowInsetsListener { _, insets ->
            val top: Int
            val bottom: Int
            val left: Int
            val right: Int
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val bars = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout(),
                )
                top = bars.top
                bottom = bars.bottom
                left = bars.left
                right = bars.right
            } else {
                @Suppress("DEPRECATION")
                top = insets.systemWindowInsetTop
                @Suppress("DEPRECATION")
                bottom = insets.systemWindowInsetBottom
                @Suppress("DEPRECATION")
                left = insets.systemWindowInsetLeft
                @Suppress("DEPRECATION")
                right = insets.systemWindowInsetRight
            }
            content.setPadding(
                left + baseH,
                top + baseV,
                right + baseH,
                bottom + baseV + dp(16),
            )
            insets
        }
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        if (intent == null) return
        val runRootGuarded = intent.getBooleanExtra("run_root_guarded", false)
        val runNetworkSuite = intent.getBooleanExtra("run_network_suite", false)
        val runCanary = intent.getBooleanExtra("run_canary_suite", false)
        val runFull = intent.getBooleanExtra("run_full_fixture", false)
        val burstCount = intent.getIntExtra("burst_count", 0)
        val autoRun = intent.getBooleanExtra("auto_run", false)

        when {
            runRootGuarded -> runRootGuardedFlow()
            runNetworkSuite -> runNetworkSampleSuite()
            runCanary -> runPhase3CanarySuite()
            runFull -> runFullFixture(followedByBurstCount = burstCount.coerceAtLeast(0))
            burstCount > 0 -> runBurstTest(burstCount)
            autoRun -> runSmokeBatch(intent.getIntExtra("iterations", 5))
        }
    }

    private fun startLoopbackEchoServer() {
        executor.execute {
            try {
                val socket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
                serverSocket = socket
                serverPort = socket.localPort
                runOnUiThreadSafe {
                    if (statusView.text == "FridaScope Fixture Ready") {
                        statusView.text = "Loopback echo ready on 127.0.0.1:$serverPort"
                    }
                }
                while (!socket.isClosed) {
                    val client = socket.accept()
                    executor.execute {
                        runCatching {
                            client.use { c ->
                            val input = c.getInputStream()
                            val reader = BufferedReader(InputStreamReader(input))
                            val requestLine = reader.readLine() ?: ""
                            var contentLength = 0
                            val headers = LinkedHashMap<String, String>()
                            while (true) {
                                val line = reader.readLine() ?: break
                                if (line.isEmpty()) break
                                val sep = line.indexOf(':')
                                if (sep > 0) {
                                    val key = line.substring(0, sep).trim().lowercase()
                                    val value = line.substring(sep + 1).trim()
                                    headers[key] = value
                                    if (key == "content-length") {
                                        contentLength = value.toIntOrNull() ?: 0
                                    }
                                }
                            }
                            val reqBody = if (contentLength in 1..65536) {
                                val buf = CharArray(contentLength)
                                var readTotal = 0
                                while (readTotal < contentLength) {
                                    val n = reader.read(buf, readTotal, contentLength - readTotal)
                                    if (n < 0) break
                                    readTotal += n
                                }
                                String(buf, 0, readTotal).toByteArray(Charsets.UTF_8)
                            } else {
                                ByteArray(0)
                            }
                            val out = c.getOutputStream()
                            if (NetworkSampleSuite.handleServerRequest(requestLine, headers, reqBody, out)) {
                                return@use
                            }
                            val isPayloadEcho = requestLine.contains("/api/payload-echo")
                            val body = if (isPayloadEcho) {
                                val pad = "x".repeat(5200)
                                """{"status":"ok","endpoint":"payload-echo","refresh_token":"SMOKE_SECRET_REFRESH_9988","payload_pad":"$pad"}"""
                            } else {
                                """{"status":"ok"}"""
                            }
                            val bodyBytes = body.toByteArray(Charsets.UTF_8)
                            val extraHeaders = if (isPayloadEcho) {
                                "Set-Cookie: sid=SMOKE_SECRET_RESP_COOKIE; HttpOnly\r\n"
                            } else {
                                ""
                            }
                            val resp = "HTTP/1.1 200 OK\r\n" +
                                "Content-Type: application/json; charset=utf-8\r\n" +
                                extraHeaders +
                                "Content-Length: ${bodyBytes.size}\r\n" +
                                "Connection: close\r\n\r\n"
                            out.write(resp.toByteArray(Charsets.UTF_8))
                            out.write(bodyBytes)
                            out.flush()
                            }
                        }
                    }
                }
            } catch (_: Exception) {
                // Socket closed during teardown.
            }
        }
    }

    private fun awaitLoopbackPort(): Int {
        var waited = 0
        while (serverPort == 0 && waited < 40) {
            Thread.sleep(50)
            waited++
        }
        return serverPort
    }

    private fun runNetworkSampleSuite() {
        executor.execute {
            runOnUiThreadSafe {
                statusView.text = "Running high-detail network sample suite (14 scenarios)..."
            }
            val port = awaitLoopbackPort()
            if (port == 0) {
                runOnUiThreadSafe {
                    statusView.text = "Loopback echo server unavailable"
                }
                return@execute
            }
            val result = NetworkSampleSuite.runAll(port)
            runOnUiThreadSafe {
                updateStatus(result.formatSummary(port))
            }
        }
    }

    private fun runSmokeBatch(iterations: Int) {
        executor.execute {
            val port = awaitLoopbackPort()
            if (port == 0) return@execute

            var okCount = 0
            for (i in 1..iterations) {
                if (sendSyntheticHttpRequest(port, "/api/smoke")) {
                    okCount++
                }
                Thread.sleep(150)
            }
            runOnUiThreadSafe {
                statusView.text = "Completed $okCount/$iterations smoke requests"
                launchSecondActivityAutoReturn()
            }
        }
    }

    private fun runFullFixture(followedByBurstCount: Int = 0) {
        executor.execute {
            runOnUiThreadSafe {
                statusView.text = "Running full 6-category + root probe fixture..."
            }

            // 1. Network: synthetic HttpURLConnection requests with canary secrets, JSON POST payload & >4KB response.
            val port = awaitLoopbackPort()
            var netOk = 0
            if (port != 0) {
                for (i in 1..2) {
                    if (sendSyntheticHttpRequest(port, "/api/fixture/$i")) {
                        netOk++
                    }
                }
                if (sendSyntheticPostJsonRequest(port, "/api/payload-echo")) {
                    netOk++
                }
            }

            // 2. File: create/write/read/delete inside private filesDir via FileOutputStream/FileInputStream.
            val fileSummary = runFileProbe()

            // 3. Crypto: AES/CBC/PKCS5Padding + SecretKeySpec (16-byte canary key) + SHA-256 MessageDigest.
            val cryptoSummary = runCryptoProbe()

            // 4. IPC: sendBroadcast with synthetic secret extra + getPackageInfo Binder call.
            val ipcSummary = runIpcProbe()

            // 5. Location: passive provider lookup safely wrapped in SecurityException guard.
            val locationSummary = runLocationProbe()

            // 6. Detection probe: read-only root binary existence check (never alters device state).
            val suExists = runCatching { File("/system/bin/su").exists() }.getOrDefault(false)

            // Optional chained burst when both extras are supplied.
            val burstLine = if (followedByBurstCount > 0) {
                executeBurstInternal(followedByBurstCount)
            } else {
                null
            }

            val summary = buildString {
                appendLine("Full 6-Category + Probe Fixture Complete")
                appendLine("network: $netOk/3 OK (127.0.0.1:$port)")
                appendLine("file: $fileSummary")
                appendLine("crypto: $cryptoSummary")
                appendLine("ipc: $ipcSummary")
                appendLine("location: $locationSummary")
                appendLine("lifecycle: launching SecondActivity (auto-return)")
                append("root probe (/system/bin/su exists): $suExists")
                if (burstLine != null) {
                    appendLine()
                    append(burstLine)
                }
            }

            // 7. Lifecycle (+ IPC startActivity): launch SecondActivity with auto-finish return.
            runOnUiThreadSafe {
                updateStatus(summary)
                launchSecondActivityAutoReturn()
            }
        }
    }

    private fun sendSyntheticHttpRequest(port: Int, path: String): Boolean {
        return try {
            val url = URL("http://127.0.0.1:$port$path?api_key=SMOKE_SECRET_QUERY")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 2000
                readTimeout = 2000
                setRequestProperty("Authorization", "Bearer SMOKE_SECRET")
                setRequestProperty("Cookie", "sid=SMOKE_SECRET_COOKIE")
                setRequestProperty("X-Note", "smoke-🔥-utf8")
            }
            val code = conn.responseCode
            runCatching { conn.inputStream?.use { it.readBytes() } }
            conn.disconnect()
            code == 200
        } catch (_: Exception) {
            false
        }
    }

    private fun sendSyntheticPostJsonRequest(port: Int, path: String): Boolean {
        return try {
            val url = URL("http://127.0.0.1:$port$path")
            val payload = """{"action":"checkout","user":"fixture","password":"SMOKE_SECRET_PASSWORD_77","access_token":"SMOKE_SECRET_BODY_TOKEN_88"}"""
            val payloadBytes = payload.toByteArray(Charsets.UTF_8)
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 2000
                readTimeout = 2000
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Authorization", "Bearer SMOKE_SECRET")
            }
            conn.outputStream.use { out ->
                out.write(payloadBytes)
                out.flush()
            }
            val code = conn.responseCode
            runCatching { conn.inputStream?.use { it.readBytes() } }
            conn.disconnect()
            code == 200
        } catch (_: Exception) {
            false
        }
    }

    private fun runFileProbe(): String {
        return try {
            val probeFile = File(filesDir, "fixture_probe.txt")
            val payload = "fridascope-fixture-file-probe\n".toByteArray(Charsets.UTF_8)
            FileOutputStream(probeFile).use { out ->
                out.write(payload)
                out.flush()
            }
            val readBytes = FileInputStream(probeFile).use { input ->
                input.readBytes().size
            }
            val deleted = probeFile.delete()
            "wrote=${payload.size}B read=${readBytes}B deleted=$deleted"
        } catch (e: Exception) {
            "error=${e.javaClass.simpleName}"
        }
    }

    private fun runCryptoProbe(): String {
        return try {
            val keyBytes = "CANARY_AES_KEY16".toByteArray(Charsets.US_ASCII)
            val keySpec = SecretKeySpec(keyBytes, "AES")
            val ivSpec = IvParameterSpec(ByteArray(16) { idx -> idx.toByte() })
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec)
            val encrypted = cipher.doFinal("fridascope-crypto-probe".toByteArray(Charsets.UTF_8))
            val digest = MessageDigest.getInstance("SHA-256").digest(encrypted)
            "aes=${encrypted.size}B sha256=${digest.size}B"
        } catch (e: Exception) {
            "error=${e.javaClass.simpleName}"
        }
    }

    private fun runIpcProbe(): String {
        return try {
            val pingIntent = Intent("com.fridascope.fixture.PING")
                .setPackage(packageName)
                .putExtra("token", "SMOKE_SECRET_INTENT")
                .putExtra("note", "fixture")
            sendBroadcast(pingIntent)

            @Suppress("DEPRECATION")
            val pkgInfo = packageManager.getPackageInfo(packageName, 0)
            "broadcast=PING pkgInfo=${pkgInfo.versionName ?: "ok"}"
        } catch (e: Exception) {
            "error=${e.javaClass.simpleName}"
        }
    }

    @SuppressLint("MissingPermission")
    private fun runLocationProbe(): String {
        return try {
            val lm = getSystemService(LocationManager::class.java)
            val loc = lm?.getLastKnownLocation(LocationManager.PASSIVE_PROVIDER)
            if (loc != null) {
                "passive=present"
            } else {
                "passive=null (hook exercised)"
            }
        } catch (_: SecurityException) {
            "SecurityException caught (hook exercised)"
        } catch (e: Exception) {
            "error=${e.javaClass.simpleName}"
        }
    }

    private fun runRootGuardedFlow() {
        executor.execute {
            runOnUiThreadSafe {
                statusView.text = "Running root-guarded self-check..."
            }

            val checkResult = RootDetectionSelfCheck.runAllChecks(this@MainActivity)
            if (checkResult.detected) {
                val reasonsJoined = checkResult.reasons.joinToString(", ")
                Log.w(LOG_TAG, "ROOT_GUARD_REFUSED: $reasonsJoined")
                runOnUiThreadSafe {
                    statusView.text = "REFUSED: Root/Frida detected ($reasonsJoined)"
                }
                return@execute
            }

            Log.i(LOG_TAG, "ROOT_GUARD_ALLOWED")
            runOnUiThreadSafe {
                statusView.text = "ALLOWED: Environment clean — running protected flow"
            }

            val port = awaitLoopbackPort()
            val httpOk = if (port != 0) runProtectedHttpFlow(port) else false
            val fileSummary = runProtectedFileFlow()
            val cryptoSummary = runProtectedCryptoFlow()

            val summary = buildString {
                appendLine("ALLOWED: Environment clean — running protected flow")
                appendLine("http(/api/protected-business-flow): $httpOk (127.0.0.1:$port)")
                appendLine("file(protected_session.dat): $fileSummary")
                append("crypto(AES/CBC+SHA-256): $cryptoSummary")
            }

            runOnUiThreadSafe {
                statusView.text = summary
                launchSecondActivityAutoReturn()
            }
        }
    }

    private fun runProtectedHttpFlow(port: Int): Boolean {
        return try {
            val url = URL("http://127.0.0.1:$port/api/protected-business-flow")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 2000
                readTimeout = 2000
                setRequestProperty("Authorization", "Bearer $CANARY_AUTH")
            }
            val code = conn.responseCode
            runCatching { conn.inputStream?.use { it.readBytes() } }
            conn.disconnect()
            code == 200
        } catch (_: Exception) {
            false
        }
    }

    private fun runProtectedFileFlow(): String {
        return try {
            val sessionFile = File(filesDir, "protected_session.dat")
            val payload = "fridascope-protected-session-data\n".toByteArray(Charsets.UTF_8)
            FileOutputStream(sessionFile).use { out ->
                out.write(payload)
                out.flush()
            }
            val readBytes = FileInputStream(sessionFile).use { input ->
                input.readBytes().size
            }
            val deleted = sessionFile.delete()
            "wrote=${payload.size}B read=${readBytes}B deleted=$deleted"
        } catch (e: Exception) {
            "error=${e.javaClass.simpleName}"
        }
    }

    private fun runProtectedCryptoFlow(): String {
        return try {
            val keySpec = SecretKeySpec(CANARY_AES_KEY_16.toByteArray(Charsets.UTF_8), "AES")
            val ivSpec = IvParameterSpec(CANARY_AES_IV_16.toByteArray(Charsets.UTF_8))
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec)
            val encrypted = cipher.doFinal("fridascope-protected-business-flow".toByteArray(Charsets.UTF_8))
            val digest = MessageDigest.getInstance("SHA-256").digest(encrypted)
            "aes=${encrypted.size}B sha256=${digest.size}B"
        } catch (e: Exception) {
            "error=${e.javaClass.simpleName}"
        }
    }

    private fun runPhase3CanarySuite() {
        executor.execute {
            runOnUiThreadSafe {
                statusView.text = "Running Phase 3 Canary Suite (4 surfaces)..."
            }

            val port = awaitLoopbackPort()
            val httpOk = if (port != 0) runCanaryHttpSurface(port) else false
            val rawSocketOk = if (port != 0) runCanaryRawSocketSurface(port) else false
            val cipherOk = runCanaryCipherSurface()
            val intentOk = runCanaryIntentSurface()

            val passed = listOf(httpOk, rawSocketOk, cipherOk, intentOk).count { it }
            runOnUiThreadSafe {
                statusView.text = buildString {
                    appendLine("Phase 3 Canary Suite Complete ($passed/4 surfaces)")
                    append("http=$httpOk | rawSocket=$rawSocketOk | cipher=$cipherOk | intent=$intentOk")
                }
            }
        }
    }

    private fun runCanaryHttpSurface(port: Int): Boolean {
        return try {
            val url = URL("http://127.0.0.1:$port/api/canary?jwt=$CANARY_JWT&api_key=$CANARY_AUTH")
            val conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 2000
                readTimeout = 2000
                setRequestProperty("Authorization", "Bearer $CANARY_AUTH")
                setRequestProperty("Cookie", "session=$CANARY_COOKIE; theme=dark")
                setRequestProperty("X-Auth-Token", CANARY_JWT)
            }
            val code = conn.responseCode
            runCatching { conn.inputStream?.use { it.readBytes() } }
            conn.disconnect()
            code == 200
        } catch (_: Exception) {
            false
        }
    }

    private fun runCanaryRawSocketSurface(port: Int): Boolean {
        return try {
            val rawRequest = (
                "GET /api/canary-raw HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:$port\r\n" +
                    "Authorization: Bearer $CANARY_AUTH\r\n" +
                    "Cookie: sid=$CANARY_COOKIE\r\n" +
                    "X-Custom-Token: $CANARY_JWT\r\n" +
                    "Connection: close\r\n" +
                    "\r\n"
                ).toByteArray(Charsets.UTF_8)

            Socket("127.0.0.1", port).use { socket ->
                socket.soTimeout = 2000
                socket.getOutputStream().apply {
                    write(rawRequest)
                    flush()
                }
                val responseBytes = socket.getInputStream().readBytes()
                responseBytes.isNotEmpty()
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun runCanaryCipherSurface(): Boolean {
        return try {
            val keySpec = SecretKeySpec(CANARY_AES_KEY_16.toByteArray(Charsets.UTF_8), "AES")
            val ivSpec = IvParameterSpec(CANARY_AES_IV_16.toByteArray(Charsets.UTF_8))
            val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec)
            val encrypted = cipher.doFinal("fridascope-phase3-canary".toByteArray(Charsets.UTF_8))
            encrypted.isNotEmpty()
        } catch (_: Exception) {
            false
        }
    }

    private fun runCanaryIntentSurface(): Boolean {
        return try {
            val nestedBundle = Bundle().apply {
                putString("token", CANARY_AUTH)
                putString("secret_key", CANARY_KEY)
            }
            val canaryIntent = Intent("com.fridascope.fixture.CANARY")
                .setPackage(packageName)
                .putExtra("Authorization", "Bearer $CANARY_AUTH")
                .putExtra("Cookie", "sid=$CANARY_COOKIE")
                .putExtra("com.fridascope.fixture.AUTH_TOKEN", CANARY_JWT)
                .putExtra("nested_creds", nestedBundle)
            sendBroadcast(canaryIntent)
            true
        } catch (_: Exception) {
            false
        }
    }

    private fun runBurstTest(totalCalls: Int) {
        val targetCalls = totalCalls.coerceAtLeast(1)
        executor.execute {
            runOnUiThreadSafe {
                statusView.text = "Running $targetCalls-call file/IPC burst..."
            }
            val resultLine = executeBurstInternal(targetCalls)
            runOnUiThreadSafe {
                statusView.text = resultLine
            }
        }
    }

    private fun executeBurstInternal(targetCalls: Int): String {
        val uiTicks = AtomicInteger(0)
        val running = AtomicBoolean(true)
        val heartbeat = object : Runnable {
            override fun run() {
                if (running.get() && !isDestroyed) {
                    uiTicks.incrementAndGet()
                    mainHandler.postDelayed(this, 16L)
                }
            }
        }
        mainHandler.post(heartbeat)

        val startMs = SystemClock.elapsedRealtime()
        var fileOps = 0
        var ipcOps = 0
        val payload = "fridascope-burst".toByteArray(Charsets.UTF_8)
        val readBuf = ByteArray(payload.size)
        val tempFiles = Array(16) { idx -> File(cacheDir, "burst_$idx.tmp") }

        try {
            for (i in 0 until targetCalls) {
                if (Thread.currentThread().isInterrupted || isDestroyed) break
                if (i % 2 == 0) {
                    val file = tempFiles[(i / 2) % tempFiles.size]
                    FileOutputStream(file).use { out ->
                        out.write(payload)
                    }
                    FileInputStream(file).use { input ->
                        input.read(readBuf)
                    }
                    fileOps += 2
                } else {
                    @Suppress("DEPRECATION")
                    packageManager.getApplicationInfo(packageName, 0)
                    ipcOps++
                }
            }
        } catch (_: Exception) {
            // Best-effort burst execution.
        } finally {
            running.set(false)
            mainHandler.removeCallbacks(heartbeat)
            for (file in tempFiles) {
                runCatching { file.delete() }
            }
        }

        val elapsedMs = SystemClock.elapsedRealtime() - startMs
        val ticks = uiTicks.get()
        return "Burst complete ($targetCalls iterations): fileOps=$fileOps ipcOps=$ipcOps in ${elapsedMs}ms | UI responsive (ticks=$ticks)"
    }

    private fun launchSecondActivityAutoReturn() {
        if (!isFinishing && !isDestroyed) {
            startActivity(
                Intent(this@MainActivity, SecondActivity::class.java)
                    .putExtra("auto_finish_ms", 600L)
            )
        }
    }

    private fun runOnUiThreadSafe(block: () -> Unit) {
        if (!isFinishing && !isDestroyed) {
            runOnUiThread {
                if (!isFinishing && !isDestroyed) {
                    block()
                }
            }
        }
    }

    override fun onDestroy() {
        runCatching { serverSocket?.close() }
        executor.shutdownNow()
        super.onDestroy()
    }

    companion object {
        private const val LOG_TAG = "FridaScopeFixture"
        private const val DEFAULT_BURST_COUNT = 2000
        private const val CANARY_AUTH = "CANARY_AUTH_991"
        private const val CANARY_COOKIE = "CANARY_COOKIE_992"
        private const val CANARY_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnk5OTMifQ.Y2FuYXJ5OTkzX3NpZw"
        private const val CANARY_KEY = "CANARY_KEY_994"
        private const val CANARY_AES_KEY_16 = "CANARY_KEY_994__"
        private const val CANARY_AES_IV_16 = "0123456789abcdef"
    }
}
