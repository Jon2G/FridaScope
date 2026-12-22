package com.fridascope.pccli

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareStore
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.persistence.InMemoryPayloadStore
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.ssl.LocalCaStore
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import com.fridascope.pccli.adb.AdbClient
import com.fridascope.pccli.adb.AdbException
import com.fridascope.pccli.adb.CommandResult
import com.fridascope.pccli.adb.CommandRunner
import com.fridascope.pccli.server.LocalControlServer
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.net.HttpURLConnection
import java.net.URL
import java.nio.file.Files
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class AdbAndControlServerParityTest {

    private val json = Json { ignoreUnknownKeys = true }

    private class RecordingRunner(
        private val handler: (List<String>) -> CommandResult,
    ) : CommandRunner {
        val calls = mutableListOf<List<String>>()
        override fun run(args: List<String>, timeoutMs: Long): CommandResult {
            calls.add(args)
            return handler(args)
        }
    }

    private class FakeTransport : FridaTransport {
        @Volatile
        var lastCallback: NativeSessionCallback? = null

        @Volatile
        var lastScriptSource: String = ""

        override fun fridaVersion(): String = "17.32.1-test"
        override fun pingServer(address: String): String = "ok"
        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            lastScriptSource = scriptSource
            lastCallback = callback
            return object : ActiveTransportSession {
                override val pid: Int = 5555
                override fun postMessage(messageJson: String) = Unit
                override fun close() = Unit
            }
        }
    }

    private fun httpRequest(
        url: String,
        method: String = "GET",
        body: String? = null,
    ): Pair<Int, String> {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 5_000
            readTimeout = 5_000
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
        }
        return try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.use { it.readBytes().toString(Charsets.UTF_8) }.orEmpty()
            code to text
        } finally {
            conn.disconnect()
        }
    }

    private fun decodeCommand(args: List<String>): String {
        val joined = args.joinToString(" ")
        val b64Match = Regex("""echo ([A-Za-z0-9+/=]+) \| base64 -d \| su -c sh""").find(joined)
        return if (b64Match != null) {
            String(Base64.getDecoder().decode(b64Match.groupValues[1]), Charsets.UTF_8)
        } else {
            joined
        }
    }

    // -------------------------------------------------------------------------
    // 1. AdbClient Frida-server lifecycle & SSL / proxy helpers
    // -------------------------------------------------------------------------

    @Test
    fun adbClient_fridaServerStartStopEnforcesLoopbackOnlyAndMissingBinaryErrors() {
        val devicesOut = "List of devices attached\nPIX11   device model:Pixel_11_Pro_XL device:kodiak\n"

        // Start succeeds strictly on 127.0.0.1:27042
        var startedOnce = false
        val startRunner = RecordingRunner { args ->
            val decoded = decodeCommand(args)
            when {
                decoded.contains("devices -l") -> CommandResult(0, devicesOut, "")
                decoded.contains("nohup") -> {
                    startedOnce = true
                    CommandResult(0, "LISTEN 0 128 127.0.0.1:27042 0.0.0.0:* users:((\"frida-server\",pid=1234,fd=3))\n", "")
                }
                decoded.contains("kill -TERM") -> {
                    startedOnce = false
                    CommandResult(0, "", "")
                }
                decoded.contains("grep :27042") && !startedOnce -> CommandResult(1, "", "")
                decoded.contains("grep :27042") && startedOnce ->
                    CommandResult(0, "LISTEN 0 128 127.0.0.1:27042 0.0.0.0:*\n", "")
                else -> CommandResult(0, "", "")
            }
        }
        val adb = AdbClient(adbPath = "adb", runner = startRunner)
        val started = adb.startFridaServerLoopback("PIX11", 27042)
        assertTrue(started.running)
        assertTrue(started.loopbackOnly)
        assertEquals("127.0.0.1:27042", started.bindAddress)
        assertTrue(startRunner.calls.any { it.joinToString(" ").contains("-l 127.0.0.1:27042 -D") })

        val stopped = adb.stopFridaServer("PIX11", 27042)
        assertFalse(stopped.running)
        assertTrue(stopped.details.contains("stopped cleanly"))

        // Refuses non-loopback already-running frida-server
        val exposedRunner = RecordingRunner { args ->
            if (args.joinToString(" ").contains("grep :27042")) {
                CommandResult(0, "LISTEN 0 128 0.0.0.0:27042 0.0.0.0:*\n", "")
            } else {
                CommandResult(0, "", "")
            }
        }
        val exposedErr = assertFailsWith<AdbException> {
            AdbClient("adb", exposedRunner).startFridaServerLoopback("PIX11", 27042)
        }
        assertTrue(exposedErr.message!!.contains("SECURITY VIOLATION"))

        // Missing binary surfaces actionable error
        val missingRunner = RecordingRunner { args ->
            val joined = args.joinToString(" ")
            when {
                joined.contains("nohup") -> CommandResult(2, "FRIDA_BIN=MISSING\n", "")
                else -> CommandResult(1, "", "")
            }
        }
        val missingErr = assertFailsWith<AdbException> {
            AdbClient("adb", missingRunner).startFridaServerLoopback("PIX11", 27042)
        }
        assertTrue(missingErr.message!!.contains("frida-server binary"))
    }

    @Test
    fun adbClient_sslStatusClearProxyAndRestoreDeviceState() {
        var restored = false
        val runner = RecordingRunner { args ->
            val decoded = decodeCommand(args)
            when {
                decoded.contains("umount -l") -> {
                    restored = true
                    CommandResult(0, "", "")
                }
                decoded.contains("settings put global http_proxy :0") -> {
                    CommandResult(0, "", "")
                }
                decoded.contains("ROOT=1") -> {
                    val out = if (!restored) {
                        """
                        ROOT=1
                        KSU=1
                        APEX=1
                        SYS_TMPFS=1
                        APEX_TMPFS=1
                        KSU_MOD=1
                        KSU_CERTS=1a2b3c4d.0,invalid_name.txt,5e6f7a8b.0
                        DER_STAGED=1
                        PROXY=127.0.0.1:8888
                        """.trimIndent()
                    } else {
                        """
                        ROOT=1
                        KSU=1
                        APEX=1
                        SYS_TMPFS=0
                        APEX_TMPFS=0
                        KSU_MOD=0
                        KSU_CERTS=
                        DER_STAGED=0
                        PROXY=null
                        """.trimIndent()
                    }
                    CommandResult(0, out, "")
                }
                else -> CommandResult(0, "", "")
            }
        }

        val adb = AdbClient("adb", runner)
        val before = adb.checkSslEnvironment("PIX11")
        assertTrue(before.rootAvailable)
        assertTrue(before.kernelSuDetected)
        assertTrue(before.apexConscryptPresent)
        assertTrue(before.sysTmpfsMounted)
        assertTrue(before.apexTmpfsMounted)
        assertTrue(before.ksuModulePresent)
        assertEquals(listOf("1a2b3c4d.0", "5e6f7a8b.0"), before.ksuCertFiles)
        assertTrue(before.derStaged)
        assertEquals("127.0.0.1:8888", before.globalHttpProxy)

        val clearedMsg = adb.clearGlobalProxy("PIX11")
        assertTrue(clearedMsg.contains("Cleared global http_proxy"))

        val after = adb.restoreDeviceSslAndProxy("PIX11")
        assertFalse(after.sysTmpfsMounted)
        assertFalse(after.apexTmpfsMounted)
        assertFalse(after.ksuModulePresent)
        assertTrue(after.ksuCertFiles.isEmpty())
        assertFalse(after.derStaged)
        assertNull(after.globalHttpProxy)
        assertTrue(runner.calls.any { decodeCommand(it).contains("umount -l") })
        assertTrue(runner.calls.any { decodeCommand(it).contains("/data/local/tmp/cert-der.crt") })
        assertTrue(runner.calls.any { decodeCommand(it).contains("/data/adb/modules/fridascope-ca") })
    }

    // -------------------------------------------------------------------------
    // 2. LocalControlServer CodeShare, SSL, session pull/delete, and filtering
    // -------------------------------------------------------------------------

    @Test
    fun localControlServer_supportsNewAdbCodeshareSslSessionAndEventFilterEndpoints() {
        val tempRoot = Files.createTempDirectory("fridascope-pccli-parity").toFile()
        try {
            val sessionsDir = tempRoot.resolve("sessions")
            val csDir = tempRoot.resolve("codeshare")
            val payloadStore = InMemoryPayloadStore()
            val transport = FakeTransport()

            val seededReportJson = json.encodeToString(
                SessionReport(
                    sessionId = "pull_sess_01",
                    packageName = "com.example.pulled",
                    startedAt = "2026-12-22T00:00:00Z",
                    stoppedAt = "2026-12-22T00:01:00Z",
                    mode = "standalone",
                    profiles = listOf("network"),
                ),
            )
            val caDir = tempRoot.resolve("ssl")
            val caStore = LocalCaStore(caDir)
            val adbRunner = RecordingRunner { args ->
                val decoded = decodeCommand(args)
                when {
                    decoded.contains("devices -l") ->
                        CommandResult(0, "List of devices attached\nPIX11   device model:Pixel_11_Pro_XL device:kodiak\n", "")
                    decoded.contains("run-as com.fridascope.app cat files/sessions/pull_sess_01.json") ->
                        CommandResult(0, seededReportJson, "")
                    decoded.contains("nohup") ->
                        CommandResult(0, "LISTEN 0 128 127.0.0.1:27042 0.0.0.0:*\n", "")
                    decoded.contains("kill -TERM") ->
                        CommandResult(0, "", "")
                    decoded.contains("grep :27042") ->
                        CommandResult(0, "LISTEN 0 128 127.0.0.1:27042 0.0.0.0:*\n", "")
                    decoded.contains("sha256sum /data/local/tmp/cert-der.crt") -> {
                        val ca = caStore.createIfMissing()
                        CommandResult(0, "${ca.derSha256Hex}  /data/local/tmp/cert-der.crt\n", "")
                    }
                    decoded.contains("ROOT=1") ->
                        CommandResult(
                            0,
                            "ROOT=1\nKSU=1\nAPEX=1\nSYS_TMPFS=0\nAPEX_TMPFS=0\nKSU_MOD=0\nKSU_CERTS=\nDER_STAGED=0\nPROXY=null\n",
                            "",
                        )
                    else -> CommandResult(0, "", "")
                }
            }
            val adbClient = AdbClient("adb", adbRunner)
            val csClient = CodeShareClient(
                httpGet = { url ->
                    when {
                        url.contains("/api/project/dzonerzy/fridantiroot/") ->
                            """{"id":"1","project_name":"fridantiroot","description":"Root helper","frida_version":"10.2.1","likes":"54","source":"console.log('cs_loaded');"}"""
                        url.contains("/search/?query=root") ->
                            """<html><body><article><h2><a href="https://codeshare.frida.re/@dzonerzy/fridantiroot/">fridantiroot</a></h2><p>Root helper</p></article></body></html>"""
                        else -> error("Unexpected URL: $url")
                    }
                },
            )
            val csStore = CodeShareStore(csDir)
            val engine = TraceEngine(
                transport = transport,
                scriptLoaderWithFullOptions = { _, _, _ -> "// base agent\n" },
                sessionStore = SessionStore(sessionsDir),
                payloadStore = payloadStore,
                mode = "pc",
            )

            LocalControlServer(
                engine = engine,
                adbClient = adbClient,
                port = 0,
                codeShareClient = csClient,
                codeShareStore = csStore,
                localCaStore = caStore,
            ).use { server ->
                server.start()
                val base = server.baseUrl

                // Frida-server status / start / stop
                val (stCode, stBody) = httpRequest("$base/frida-server/status?port=27042")
                assertEquals(200, stCode)
                assertTrue(json.parseToJsonElement(stBody).jsonObject.getValue("loopback_only").jsonPrimitive.boolean)

                val (startSrvCode, _) = httpRequest("$base/frida-server/start", "POST", """{"port":27042}""")
                assertEquals(200, startSrvCode)

                val (stopSrvCode, _) = httpRequest("$base/frida-server/stop", "POST", """{"port":27042}""")
                assertEquals(200, stopSrvCode)

                // CodeShare recommended / search / fetch / library / toggle / delete
                val (recCode, recBody) = httpRequest("$base/codeshare/recommended")
                assertEquals(200, recCode)
                assertTrue(json.parseToJsonElement(recBody).jsonObject.getValue("scripts").jsonArray.isNotEmpty())

                val (searchCode, searchBody) = httpRequest("$base/codeshare/search?q=root")
                assertEquals(200, searchCode)
                assertEquals(
                    "fridantiroot",
                    json.parseToJsonElement(searchBody).jsonObject.getValue("scripts").jsonArray[0].jsonObject.getValue("slug").jsonPrimitive.content,
                )

                val (fetchCode, fetchBody) = httpRequest(
                    "$base/codeshare/fetch",
                    "POST",
                    """{"slug":"dzonerzy/fridantiroot","enable":true}""",
                )
                assertEquals(200, fetchCode)
                assertTrue(json.parseToJsonElement(fetchBody).jsonObject.getValue("enabled").jsonPrimitive.boolean)

                // Start trace with codeshare_scripts + verify script injection, event filtering, and full_bodies report
                val (trCode, trBody) = httpRequest(
                    "$base/traces/start",
                    "POST",
                    """{"package":"com.example.target","mode":"spawn","profiles":["network","file"],"codeshare_scripts":["dzonerzy/fridantiroot"]}""",
                )
                assertEquals(200, trCode)
                val trObj = json.parseToJsonElement(trBody).jsonObject
                val sid = trObj.getValue("session_id").jsonPrimitive.content
                assertEquals(
                    "dzonerzy/fridantiroot",
                    trObj.getValue("codeshare_scripts").jsonArray[0].jsonPrimitive.content,
                )
                assertTrue(transport.lastScriptSource.contains("console.log('cs_loaded');"))

                val cb = requireNotNull(transport.lastCallback)
                cb.onScriptMessage("""{"type":"send","payload":{"kind":"body_blob","body_id":"b_1_aa","direction":"response","content_type":"application/json","byte_len":6000,"text":"FULL_BODY_PAYLOAD_MARKER_9988"}}""")
                cb.onScriptMessage("""{"type":"send","payload":{"kind":"event","category":"network","api":"OkHttp.request","args":{"url":"https://api.example.com/v1","status":"200","response_body":"trunc...","response_body_truncated":"true","response_body_id":"b_1_aa"}}}""")
                cb.onScriptMessage("""{"type":"send","payload":{"kind":"event","category":"file","api":"libc.openat","args":{"path":"/data/local/tmp/sample.txt"}}}""")

                // Event filtering by category + search
                val (netCode, netBody) = httpRequest("$base/traces/$sid/events?category=network&search=example")
                assertEquals(200, netCode)
                val netEvents = json.parseToJsonElement(netBody).jsonObject.getValue("events").jsonArray
                assertEquals(1, netEvents.size)
                assertEquals("OkHttp.request", netEvents[0].jsonObject.getValue("api").jsonPrimitive.content)

                // Full bodies report export
                val (repCode, repBody) = httpRequest("$base/traces/$sid/report?full_bodies=true")
                assertEquals(200, repCode)
                assertTrue(repBody.contains("FULL_BODY_PAYLOAD_MARKER_9988"))

                val (stopCode, _) = httpRequest("$base/traces/stop", "POST", """{"session_id":"$sid"}""")
                assertEquals(200, stopCode)
                assertTrue(adbRunner.calls.any { it.contains("push") && it.any { a -> a.contains("fridascope-sess-$sid.json") } })
                assertTrue(adbRunner.calls.any { decodeCommand(it).contains("files/sessions/$sid.json") })
                assertTrue(adbRunner.calls.any { it.contains(AdbClient.ACTION_REFRESH_STATE) })

                // Pull standalone session via ADB
                val (pullCode, pullBody) = httpRequest("$base/sessions/pull", "POST", """{"session_id":"pull_sess_01"}""")
                assertEquals(200, pullCode)
                assertEquals(
                    "com.example.pulled",
                    json.parseToJsonElement(pullBody).jsonObject.getValue("package").jsonPrimitive.content,
                )

                // Delete persisted session
                val (delCode, delBody) = httpRequest("$base/sessions/$sid", "DELETE")
                assertEquals(200, delCode)
                assertTrue(json.parseToJsonElement(delBody).jsonObject.getValue("deleted").jsonPrimitive.boolean)

                val (delMissCode, _) = httpRequest("$base/sessions/$sid", "DELETE")
                assertEquals(404, delMissCode)

                // Toggle & delete CodeShare library entry
                val (togCode, togBody) = httpRequest(
                    "$base/codeshare/toggle",
                    "POST",
                    """{"slug":"dzonerzy/fridantiroot","enabled":false}""",
                )
                assertEquals(200, togCode)
                assertFalse(json.parseToJsonElement(togBody).jsonObject.getValue("scripts").jsonArray[0].jsonObject.getValue("enabled").jsonPrimitive.boolean)

                val (csDelCode, csDelBody) = httpRequest("$base/codeshare/library?slug=dzonerzy/fridantiroot", "DELETE")
                assertEquals(200, csDelCode)
                assertTrue(json.parseToJsonElement(csDelBody).jsonObject.getValue("scripts").jsonArray.isEmpty())

                // SSL status, clear proxy, restore device SSL
                val (sslCode, sslBody) = httpRequest("$base/ssl/status")
                assertEquals(200, sslCode)
                assertTrue(json.parseToJsonElement(sslBody).jsonObject.getValue("root_available").jsonPrimitive.boolean)

                val (clrCode, clrBody) = httpRequest("$base/ssl/proxy/clear", "POST", "{}")
                assertEquals(200, clrCode)
                assertTrue(json.parseToJsonElement(clrBody).jsonObject.getValue("ok").jsonPrimitive.boolean)

                val (resCode, resBody) = httpRequest("$base/ssl/restore", "POST", "{}")
                assertEquals(200, resCode)
                assertFalse(json.parseToJsonElement(resBody).jsonObject.getValue("apex_tmpfs_mounted").jsonPrimitive.boolean)

                // SSL install-system, stage-der, proxy start/stop
                val (instCode, instBody) = httpRequest("$base/ssl/install-system", "POST", """{"persist_ksu":true}""")
                assertEquals(200, instCode)
                assertTrue(json.parseToJsonElement(instBody).jsonObject.getValue("root_available").jsonPrimitive.boolean)
                val installScript = adbRunner.calls.map { decodeCommand(it) }.first {
                    it.contains("fridascope-ca-stage.pem") && it.contains("base64 -d")
                }
                assertFalse(installScript.contains('\r'), "Root script must use Unix LF line endings")
                val nsenterBlock = installScript.substringAfter("nsenter --mount=/proc/1/ns/mnt -- sh -c '").substringBefore("'\nif [ -d /data/adb/modules ]")
                assertTrue(nsenterBlock.contains("SYS_DIR=/system/etc/security/cacerts"))
                assertTrue(nsenterBlock.contains("APEX_DIR=/apex/com.android.conscrypt/cacerts"))
                assertTrue(installScript.contains("service.sh"))

                val (derCode, derBody) = httpRequest("$base/ssl/stage-der", "POST", "{}")
                assertEquals(200, derCode)
                assertTrue(json.parseToJsonElement(derBody).jsonObject.getValue("details").jsonPrimitive.content.contains("SHA-256 verified"))

                val freeProxyPort = java.net.ServerSocket(0).use { it.localPort }
                val (pStartCode, pStartBody) = httpRequest("$base/proxy/start", "POST", """{"port":$freeProxyPort,"apply_global_proxy":true}""")
                assertEquals(200, pStartCode)
                val pStartObj = json.parseToJsonElement(pStartBody).jsonObject
                assertTrue(pStartObj.getValue("running").jsonPrimitive.boolean)
                val boundPort = pStartObj.getValue("port").jsonPrimitive.content.toInt()
                assertTrue(boundPort > 0)
                assertEquals("127.0.0.1:$boundPort", pStartObj.getValue("global_http_proxy").jsonPrimitive.content)
                assertTrue(adbRunner.calls.any { it.contains("reverse") && it.contains("tcp:$boundPort") })
                assertTrue(adbRunner.calls.any { decodeCommand(it).contains("settings put global http_proxy 127.0.0.1:$boundPort") })

                val (pStopCode, pStopBody) = httpRequest("$base/proxy/stop", "POST", "{}")
                assertEquals(200, pStopCode)
                assertFalse(json.parseToJsonElement(pStopBody).jsonObject.getValue("running").jsonPrimitive.boolean)
                assertTrue(adbRunner.calls.any { it.contains("--remove") && it.contains("tcp:$boundPort") })
                assertTrue(adbRunner.calls.any { decodeCommand(it).contains("settings delete global http_proxy") })
            }
        } finally {
            tempRoot.deleteRecursively()
        }
    }
}
