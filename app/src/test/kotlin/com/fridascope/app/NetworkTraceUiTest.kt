package com.fridascope.app

import com.fridascope.engine.TraceEngine
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.TraceEvent
import com.fridascope.engine.proxy.ProxyHttpExchange
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class NetworkTraceUiTest {

    private class FakeTransport : FridaTransport {
        var callback: NativeSessionCallback? = null

        override fun fridaVersion(): String = "17.9.1"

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
                override val pid: Int = 4242
                override fun postMessage(messageJson: String) {}
                override fun close() {}
            }
        }
    }

    private class InMemoryPreferenceStore : BooleanPreferenceStore {
        private val booleans = LinkedHashMap<String, Boolean>()
        private val ints = LinkedHashMap<String, Int>()
        var syncWrites: Int = 0
            private set

        override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
            booleans[key] ?: defaultValue

        override fun putBooleanSync(key: String, value: Boolean): Boolean {
            syncWrites += 1
            booleans[key] = value
            return true
        }

        override fun getInt(key: String, defaultValue: Int): Int =
            ints[key] ?: defaultValue

        override fun putIntSync(key: String, value: Int): Boolean {
            syncWrites += 1
            ints[key] = value
            return true
        }
    }

    @Test
    fun parseCallStackFrames_handlesEmptyBlankAndMultiLineJavaTraces() {
        assertEquals(emptyList(), parseCallStackFrames(null))
        assertEquals(emptyList(), parseCallStackFrames(""))
        assertEquals(emptyList(), parseCallStackFrames("   \n\t\r\n  "))

        val rawStack = """
            java.lang.Throwable
                at com.example.app.net.ApiClient.fetchProfile(ApiClient.kt:84)
              at com.example.app.ui.ProfileViewModel.load(ProfileViewModel.kt:41)

            com.example.app.MainActivity.onResume(MainActivity.kt:29)
        """.trimIndent()

        val frames = parseCallStackFrames(rawStack)
        assertEquals(
            listOf(
                "com.example.app.net.ApiClient.fetchProfile(ApiClient.kt:84)",
                "com.example.app.ui.ProfileViewModel.load(ProfileViewModel.kt:41)",
                "com.example.app.MainActivity.onResume(MainActivity.kt:29)",
            ),
            frames,
        )
    }

    @Test
    fun networkEventBadgeFlagsAndTabsRemainConsistent() {
        // tabsForCategory("network") must remain strictly unchanged for backward compatibility.
        assertEquals(
            listOf(
                EventDetailTab.OVERVIEW,
                EventDetailTab.REQUEST,
                EventDetailTab.RESPONSE,
                EventDetailTab.RAW,
            ),
            tabsForCategory("network"),
        )

        val proxyWithStack = TraceEvent(
            t = 1.0,
            category = "network",
            api = "Proxy.https",
            args = mapOf(
                "source" to "proxy",
                "proxy_exchange_id" to "px_1",
                "status" to "200",
                "call_stack" to "com.example.Api.call(Api.kt:12)\ncom.example.Ui.run(Ui.kt:5)",
            ),
            count = 1,
        )
        assertTrue(isProxyCapturedEvent(proxyWithStack))
        assertTrue(hasCallStack(proxyWithStack))
        assertEquals("Proxy", resolveNetworkCaptureSource(proxyWithStack))

        val legacyCaptureSourceProxy = TraceEvent(
            t = 1.1,
            category = "network",
            api = "Http.exchange",
            args = mapOf("capture_source" to "local_proxy", "status" to "204"),
            count = 1,
        )
        assertTrue(isProxyCapturedEvent(legacyCaptureSourceProxy))
        assertFalse(hasCallStack(legacyCaptureSourceProxy))
        assertEquals("Proxy", resolveNetworkCaptureSource(legacyCaptureSourceProxy))

        val fridaHookOnly = TraceEvent(
            t = 1.2,
            category = "network",
            api = "OkHttp.request",
            args = mapOf(
                "method" to "GET",
                "url" to "https://api.example.com/health",
                "call_stack" to "com.example.HealthCheck.ping(HealthCheck.kt:19)",
            ),
            count = 1,
        )
        assertFalse(isProxyCapturedEvent(fridaHookOnly))
        assertTrue(hasCallStack(fridaHookOnly))
        assertEquals("Frida", resolveNetworkCaptureSource(fridaHookOnly))
    }

    @Test
    fun endToEndCorrelatedProxyAndFridaHookEvents_surfaceStatusCodesAndCallStacksInUiState() {
        var nowMs = 1_700_000_000_000L
        val transport = FakeTransport()
        val engine = TraceEngine(
            transport = transport,
            scriptLoader = { "// stub" },
            correlatorClockMs = { nowMs },
        )

        val startResult = engine.startTrace(
            packageName = "com.example.target",
            attachMode = AttachMode.SPAWN,
            profiles = setOf(HookProfile.NETWORK),
        )
        assertTrue(startResult.isSuccess)
        val cb = transport.callback
        assertNotNull(cb)

        val cases = listOf(
            Triple(200, "OK", "/v1/items"),
            Triple(302, "Found", "/v1/redirect"),
            Triple(404, "Not Found", "/v1/missing"),
            Triple(503, "Service Unavailable", "/v1/overloaded"),
        )

        cases.forEachIndexed { idx, (statusCode, statusMessage, path) ->
            nowMs += 500L
            val url = "https://api.example.test$path"
            val stack = "com.example.target.Repo.call$statusCode(Repo.kt:${100 + idx})\\n" +
                "com.example.target.Screen.load(Screen.kt:${20 + idx})"
            val hookMsg = """
                {
                  "type": "send",
                  "payload": {
                    "kind": "event",
                    "t": ${0.5 + idx},
                    "category": "network",
                    "api": "OkHttp.request",
                    "args": {
                      "method": "GET",
                      "url": "$url",
                      "host": "api.example.test",
                      "call_stack": "$stack",
                      "thread_name": "OkHttp-Worker-$idx",
                      "req_ts_ms": "$nowMs"
                    }
                  }
                }
            """.trimIndent()

            val exchange = ProxyHttpExchange(
                exchangeId = "px_test_$statusCode",
                scheme = "https",
                method = "GET",
                url = url,
                host = "api.example.test",
                port = 443,
                pathAndQuery = path,
                statusCode = statusCode,
                statusMessage = statusMessage,
                startedAtEpochMs = nowMs + 15L,
                durationMs = 42L,
                requestHeaders = listOf("Host" to "api.example.test"),
                responseHeaders = listOf("Content-Type" to "application/json"),
                requestContentType = "",
                responseContentType = "application/json",
                requestBodyBytes = 0L,
                responseBodyBytes = 18L,
                requestBodyCaptured = ByteArray(0),
                responseBodyCaptured = """{"code":$statusCode}""".toByteArray(Charsets.UTF_8),
            )

            // Exercise both hook-first (even idx) and retroactive proxy-first (odd idx) ordering.
            if (idx % 2 == 0) {
                cb.onScriptMessage(hookMsg)
                engine.ingestProxyExchange(exchange)
            } else {
                engine.ingestProxyExchange(exchange)
                cb.onScriptMessage(hookMsg)
            }
        }

        val liveEvents = engine.state.value.events
        val filtered = filterAndCapEvents(
            events = liveEvents,
            filter = LiveReportUiFilter(selectedCategories = setOf("network")),
        )

        val proxyEvents = filtered.visibleRows.filter { isProxyCapturedEvent(it) }
        assertEquals(4, proxyEvents.size)

        cases.forEachIndexed { idx, (statusCode, statusMessage, _) ->
            val ev = proxyEvents.firstOrNull { it.args["proxy_exchange_id"] == "px_test_$statusCode" }
            assertNotNull(ev, "Expected correlated proxy event for HTTP $statusCode")
            assertEquals(statusCode.toString(), ev.args["status"])
            assertEquals(statusMessage, ev.args["status_message"])
            assertTrue(isProxyCapturedEvent(ev))
            assertTrue(hasCallStack(ev))
            assertEquals("Proxy", resolveNetworkCaptureSource(ev))
            assertEquals("OkHttp.request", ev.args["caller_api"])
            assertEquals("OkHttp-Worker-$idx", ev.args["thread_name"])
            assertEquals("exact", ev.args["correlation_confidence"])

            val frames = parseCallStackFrames(ev.args["call_stack"])
            assertEquals(
                listOf(
                    "com.example.target.Repo.call$statusCode(Repo.kt:${100 + idx})",
                    "com.example.target.Screen.load(Screen.kt:${20 + idx})",
                ),
                frames,
            )

            val json = formatEventAsJson(ev)
            assertTrue(json.contains(""""status": "$statusCode""""))
            assertTrue(json.contains("com.example.target.Repo.call$statusCode"))
        }

        engine.stopTrace()
    }

    @Test
    fun isDanglingLoopbackProxy_flagsStoppedLoopbackAndIgnoresRunningOrNonLoopback() {
        assertTrue(isDanglingLoopbackProxy("127.0.0.1:8888", proxyRunning = false))
        assertTrue(isDanglingLoopbackProxy("  127.0.0.1:9090  ", proxyRunning = false))
        assertTrue(isDanglingLoopbackProxy("localhost:8888", proxyRunning = false))
        assertTrue(isDanglingLoopbackProxy("[::1]:8888", proxyRunning = false))

        assertFalse(isDanglingLoopbackProxy("127.0.0.1:8888", proxyRunning = true))
        assertFalse(isDanglingLoopbackProxy("localhost:8888", proxyRunning = true))
        assertFalse(isDanglingLoopbackProxy("192.168.1.10:8080", proxyRunning = false))
        assertFalse(isDanglingLoopbackProxy(null, proxyRunning = false))
        assertFalse(isDanglingLoopbackProxy("   ", proxyRunning = false))
    }

    @Test
    fun shouldAutoClearGlobalProxyOnStop_respectsAppOwnershipFlagAndMatchingLoopbackEndpoint() {
        // Explicit app-scoped ownership always triggers auto-clear.
        assertTrue(shouldAutoClearGlobalProxyOnStop(appliedByApp = true, activeGlobalProxy = null, stoppedPort = null))
        assertTrue(shouldAutoClearGlobalProxyOnStop(appliedByApp = true, activeGlobalProxy = "127.0.0.1:8888", stoppedPort = 8888))

        // Matching loopback endpoint triggers auto-clear even if ownership flag was false (e.g. process restart).
        assertTrue(shouldAutoClearGlobalProxyOnStop(appliedByApp = false, activeGlobalProxy = "127.0.0.1:8888", stoppedPort = 8888))
        assertTrue(shouldAutoClearGlobalProxyOnStop(appliedByApp = false, activeGlobalProxy = "  localhost:8888 ", stoppedPort = 8888))
        assertTrue(shouldAutoClearGlobalProxyOnStop(appliedByApp = false, activeGlobalProxy = "[::1]:9090", stoppedPort = 9090))

        // Different port, non-loopback host, or missing values do NOT auto-clear when not owned by app.
        assertFalse(shouldAutoClearGlobalProxyOnStop(appliedByApp = false, activeGlobalProxy = "127.0.0.1:9999", stoppedPort = 8888))
        assertFalse(shouldAutoClearGlobalProxyOnStop(appliedByApp = false, activeGlobalProxy = "192.168.1.25:8888", stoppedPort = 8888))
        assertFalse(shouldAutoClearGlobalProxyOnStop(appliedByApp = false, activeGlobalProxy = "127.0.0.1:8888", stoppedPort = null))
        assertFalse(shouldAutoClearGlobalProxyOnStop(appliedByApp = false, activeGlobalProxy = null, stoppedPort = 8888))
    }

    @Test
    fun sslAndProxyPreferences_defaultsValidationAndSyncPersistence() {
        val store = InMemoryPreferenceStore()
        val prefs = AppPreferences(store)

        // Fresh install defaults
        assertEquals(AppPreferences.DEFAULT_PROXY_PORT, prefs.getProxyPort())
        assertEquals(8888, prefs.getProxyPort())
        assertFalse(prefs.isAutoGlobalProxyEnabled())
        assertTrue(prefs.isKernelSuPersistCaEnabled())
        assertEquals(0, store.syncWrites)

        // Validation rejects out-of-range ports without writing
        assertFalse(prefs.setProxyPort(0))
        assertFalse(prefs.setProxyPort(-10))
        assertFalse(prefs.setProxyPort(65536))
        assertEquals(8888, prefs.getProxyPort())
        assertEquals(0, store.syncWrites)

        // Valid updates persist across fresh AppPreferences instance
        assertTrue(prefs.setProxyPort(9191))
        assertTrue(prefs.setAutoGlobalProxy(true))
        assertTrue(prefs.setKernelSuPersistCa(false))
        assertEquals(3, store.syncWrites)

        val reloaded = AppPreferences(store)
        assertEquals(9191, reloaded.getProxyPort())
        assertTrue(reloaded.isAutoGlobalProxyEnabled())
        assertFalse(reloaded.isKernelSuPersistCaEnabled())

        // Existing preferences remain intact
        assertTrue(reloaded.isAvoidRootDetectionEnabled())
        assertTrue(reloaded.isCaptureNetworkBodiesEnabled())
        assertEquals(27042, reloaded.getFridaPort())
    }
}
