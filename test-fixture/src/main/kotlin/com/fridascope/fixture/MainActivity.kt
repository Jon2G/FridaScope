package com.fridascope.fixture

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.location.LocationManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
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
    private val uiPingCounter = AtomicInteger(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        statusView = TextView(this).apply {
            text = "FridaScope Fixture Ready"
            textSize = 15f
            setPadding(0, 0, 0, 24)
        }

        val fullFixtureButton = Button(this).apply {
            text = "Run Full 6-Category + Probe Fixture"
            setOnClickListener { runFullFixture() }
        }

        val burstButton = Button(this).apply {
            text = "Run 2,000-Call Burst Test"
            setOnClickListener { runBurstTest(DEFAULT_BURST_COUNT) }
        }

        val smokeButton = Button(this).apply {
            text = "Trigger 5x HTTP + Lifecycle Smoke"
            setOnClickListener { runSmokeBatch(5) }
        }

        val secondActivityButton = Button(this).apply {
            text = "Open SecondActivity"
            setOnClickListener {
                startActivity(Intent(this@MainActivity, SecondActivity::class.java))
            }
        }

        val uiPingButton = Button(this).apply {
            text = "Verify UI Responsive (Ping #0)"
            setOnClickListener {
                val count = uiPingCounter.incrementAndGet()
                text = "Verify UI Responsive (Ping #$count)"
            }
        }

        val container = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 72, 48, 48)
            addView(statusView)
            addView(fullFixtureButton)
            addView(burstButton)
            addView(smokeButton)
            addView(secondActivityButton)
            addView(uiPingButton)
        }

        val scrollView = ScrollView(this).apply {
            addView(container)
        }
        setContentView(scrollView)

        startLoopbackEchoServer()
        handleIntent(intent)
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        if (intent == null) return
        val runFull = intent.getBooleanExtra("run_full_fixture", false)
        val burstCount = intent.getIntExtra("burst_count", 0)
        val autoRun = intent.getBooleanExtra("auto_run", false)

        when {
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
                    statusView.text = "Loopback echo ready on 127.0.0.1:$serverPort"
                }
                while (!socket.isClosed) {
                    val client = socket.accept()
                    executor.execute {
                        client.use { c ->
                            val reader = BufferedReader(InputStreamReader(c.getInputStream()))
                            while (true) {
                                val line = reader.readLine() ?: break
                                if (line.isEmpty()) break
                            }
                            val body = """{"status":"ok"}"""
                            val resp = "HTTP/1.1 200 OK\r\n" +
                                "Content-Type: application/json\r\n" +
                                "Content-Length: ${body.length}\r\n" +
                                "Connection: close\r\n\r\n$body"
                            c.getOutputStream().write(resp.toByteArray(Charsets.UTF_8))
                            c.getOutputStream().flush()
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

            // 1. Network: synthetic HttpURLConnection requests with canary secrets & UTF-8 header.
            val port = awaitLoopbackPort()
            var netOk = 0
            if (port != 0) {
                for (i in 1..3) {
                    if (sendSyntheticHttpRequest(port, "/api/fixture/$i")) {
                        netOk++
                    }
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
                statusView.text = summary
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
        private const val DEFAULT_BURST_COUNT = 2000
    }
}
