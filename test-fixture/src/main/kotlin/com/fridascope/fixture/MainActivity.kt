package com.fridascope.fixture

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.ServerSocket
import java.net.URL
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private val executor = Executors.newCachedThreadPool()
    private var serverSocket: ServerSocket? = null
    private var serverPort: Int = 0
    private lateinit var statusView: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        statusView = TextView(this).apply {
            text = "FridaScope Fixture Ready"
            textSize = 16f
            setPadding(0, 0, 0, 24)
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

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 96, 48, 48)
            addView(statusView)
            addView(smokeButton)
            addView(secondActivityButton)
        }
        setContentView(root)

        startLoopbackEchoServer()

        if (intent?.getBooleanExtra("auto_run", false) == true) {
            runSmokeBatch(intent.getIntExtra("iterations", 5))
        }
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        if (intent?.getBooleanExtra("auto_run", false) == true) {
            runSmokeBatch(intent.getIntExtra("iterations", 5))
        }
    }

    private fun startLoopbackEchoServer() {
        executor.execute {
            try {
                val socket = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
                serverSocket = socket
                serverPort = socket.localPort
                runOnUiThread {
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

    private fun runSmokeBatch(iterations: Int) {
        executor.execute {
            var waited = 0
            while (serverPort == 0 && waited < 40) {
                Thread.sleep(50)
                waited++
            }
            val port = serverPort
            if (port == 0) return@execute

            var okCount = 0
            for (i in 1..iterations) {
                try {
                    val url = URL("http://127.0.0.1:$port/api/smoke?api_key=SMOKE_SECRET_QUERY")
                    val conn = (url.openConnection() as HttpURLConnection).apply {
                        requestMethod = "GET"
                        connectTimeout = 2000
                        readTimeout = 2000
                        setRequestProperty("Authorization", "Bearer SMOKE_SECRET")
                        setRequestProperty("Cookie", "sid=SMOKE_SECRET_COOKIE")
                        setRequestProperty("X-Note", "smoke-🔥-utf8")
                    }
                    val code = conn.responseCode
                    conn.disconnect()
                    if (code == 200) okCount++
                } catch (_: Exception) {
                    // Best-effort fixture trigger.
                }
                Thread.sleep(150)
            }
            runOnUiThread {
                statusView.text = "Completed $okCount/$iterations smoke requests"
                startActivity(
                    Intent(this@MainActivity, SecondActivity::class.java)
                        .putExtra("auto_finish_ms", 600L)
                )
            }
        }
    }

    override fun onDestroy() {
        runCatching { serverSocket?.close() }
        executor.shutdownNow()
        super.onDestroy()
    }
}
