package com.fridascope.engine

import com.fridascope.engine.aggregation.EventAggregator
import com.fridascope.engine.hooks.HookAssetLoader
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.persistence.InMemoryPayloadStore
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.text.TextBounds
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import kotlinx.serialization.json.Json
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class NetworkPayloadAndBoundsTest {

    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun textBoundsUsesKeyAwareLimitsAndPreservesTokensHeadersAndPayloadsVerbatim() {
        val longBody = buildString {
            append("""{"user":"alice","password":"RAW_BODY_PASSWORD_11","access_token":"RAW_ACCESS_22","notes":"""")
            append("a".repeat(2500))
            append(""""}""")
        }
        val headers = "Content-Type: application/json\nAuthorization: Bearer RAW_HDR_BEARER_33\nSet-Cookie: sid=RAW_HDR_COOKIE_44; HttpOnly"
        val longScalar = "z".repeat(400)

        val bounded = TextBounds.boundArgs(
            mapOf(
                "request_body" to longBody,
                "response_headers" to headers,
                "scalar_note" to longScalar,
            ),
        )

        val bodyOut = bounded["request_body"]!!
        val hdrOut = bounded["response_headers"]!!
        val scalarOut = bounded["scalar_note"]!!

        // Bodies keep up to 4 KB while normal scalar args stay capped at 256 chars.
        assertTrue(bodyOut.length > 2000 && bodyOut.length <= TextBounds.DEFAULT_MAX_BODY_LENGTH)
        assertEquals(TextBounds.DEFAULT_MAX_ARG_LENGTH, scalarOut.length)
        assertTrue(scalarOut.endsWith("..."))

        // Tokens, passwords, Authorization, and Cookie headers are preserved unmasked.
        assertTrue(bodyOut.contains("RAW_BODY_PASSWORD_11"))
        assertTrue(bodyOut.contains("RAW_ACCESS_22"))
        assertTrue(hdrOut.contains("Authorization: Bearer RAW_HDR_BEARER_33"))
        assertTrue(hdrOut.contains("Set-Cookie: sid=RAW_HDR_COOKIE_44; HttpOnly"))
        assertFalse(bodyOut.contains("[REDACTED:"))
        assertFalse(hdrOut.contains("[REDACTED:"))
    }

    @Test
    fun eventAggregatorTrimsBodiesWhenInlineByteBudgetIsReached() {
        val aggregator = EventAggregator(
            maxUniqueRows = 100,
            maxTotalArgBytes = 1024L,
        )

        aggregator.record(
            timestampSeconds = 0.1,
            category = "network",
            api = "OkHttp.request",
            args = mapOf(
                "url" to "https://api.example.com/1",
                "response_body" to "A".repeat(800),
            ),
        )
        aggregator.record(
            timestampSeconds = 0.2,
            category = "network",
            api = "OkHttp.request",
            args = mapOf(
                "url" to "https://api.example.com/2",
                "response_body" to "B".repeat(800),
                "response_body_id" to "b_2_abc",
            ),
        )

        val events = aggregator.events()
        assertEquals(2, events.size)
        assertEquals("A".repeat(800), events[0].args["response_body"])
        assertEquals(EventAggregator.OMITTED_BODY_NOTICE, events[1].args["response_body"])
        assertEquals("b_2_abc", events[1].args["response_body_id"])
    }

    @Test
    fun traceEngineStoresUnmaskedFullBodyBlobsAndHydratesOnFullExport() {
        val tempDir = Files.createTempDirectory("fridascope-payload-test").toFile()
        val payloadStore = InMemoryPayloadStore()
        val sessionStore = SessionStore(
            sessionsDir = tempDir,
            onSessionPruned = { sid -> payloadStore.deleteSessionBodies(sid) },
        )

        var capturedCallback: NativeSessionCallback? = null
        val fakeTransport = object : FridaTransport {
            override fun pingServer(address: String): String = "ok"
            override fun fridaVersion(): String = "17.32.1"
            override fun startSession(
                address: String,
                packageName: String,
                attachMode: AttachMode,
                scriptSource: String,
                callback: NativeSessionCallback,
            ): ActiveTransportSession {
                capturedCallback = callback
                return object : ActiveTransportSession {
                    override val pid: Int = 4321
                    override fun postMessage(messageJson: String) {}
                    override fun close() {}
                }
            }
        }

        val engine = TraceEngine(
            transport = fakeTransport,
            sessionStore = sessionStore,
            payloadStore = payloadStore,
            checkpointIntervalMs = 0L,
            scriptLoaderWithFullOptions = { profiles, avoid, captureBodies ->
                HookAssetLoader.buildConfigPreamble(
                    profiles = profiles,
                    avoidRootDetection = avoid,
                    captureNetworkBodies = captureBodies,
                )
            },
        )

        val sid = engine.startTrace(
            packageName = "com.example.shop",
            attachMode = AttachMode.SPAWN,
            profiles = setOf(HookProfile.NETWORK),
            captureNetworkBodies = true,
        ).getOrThrow()

        val fullJsonBody = """{"secret_token":"RAW_FULL_BODY_TOKEN_777","items":"${"Q".repeat(6000)}"}"""
        val previewBody = fullJsonBody.take(4093) + "..."

        val blobMsg = """{"type":"send","payload":{"kind":"body_blob","body_id":"b_1_ff","direction":"response","content_type":"application/json","byte_len":${fullJsonBody.length},"text":${json.encodeToString(kotlinx.serialization.serializer<String>(), fullJsonBody)}}}"""
        val eventMsg = """{"type":"send","payload":{"kind":"event","t":1.25,"category":"network","api":"OkHttp.request","args":{"url":"https://api.shop.test/orders","method":"GET","status":"200","response_body_id":"b_1_ff","response_body_truncated":"true","response_body_bytes":"${fullJsonBody.length}","response_body":${json.encodeToString(kotlinx.serialization.serializer<String>(), previewBody)}}}}"""

        capturedCallback!!.onScriptMessage(blobMsg)
        capturedCallback!!.onScriptMessage(eventMsg)

        // Stored full body in PayloadStore preserves raw tokens and complete text.
        assertTrue(engine.hasStoredBodies(sid))
        val stored = engine.loadFullBody(sid, "b_1_ff")
        assertNotNull(stored)
        assertTrue(stored.bodyText.contains("RAW_FULL_BODY_TOKEN_777"))
        assertFalse(stored.bodyText.contains("[REDACTED:"))
        assertEquals(fullJsonBody, stored.bodyText)

        engine.stopTrace()

        // Lean export keeps 4 KB preview; full-body export hydrates complete body.
        val leanJson = engine.exportSessionJson(sid, includeFullBodies = false)!!
        val fullExportJson = engine.exportSessionJson(sid, includeFullBodies = true)!!
        assertTrue(leanJson.contains("RAW_FULL_BODY_TOKEN_777"))
        assertTrue(fullExportJson.contains("RAW_FULL_BODY_TOKEN_777"))

        val leanReport = json.decodeFromString<SessionReport>(leanJson)
        val fullReport = json.decodeFromString<SessionReport>(fullExportJson)

        assertEquals("true", leanReport.events.first().args["response_body_truncated"])
        assertTrue(leanReport.events.first().args["response_body"]!!.length <= TextBounds.DEFAULT_MAX_BODY_LENGTH)

        assertEquals("false", fullReport.events.first().args["response_body_truncated"])
        assertEquals(fullJsonBody, fullReport.events.first().args["response_body"])

        // Deleting saved session cascades to PayloadStore.
        assertTrue(engine.deleteSavedSession(sid))
        assertFalse(engine.hasStoredBodies(sid))
        assertNull(engine.loadFullBody(sid, "b_1_ff"))

        tempDir.deleteRecursively()
    }

    @Test
    fun hookAssetLoaderSerializesCaptureNetworkBodiesFlag() {
        val enabledPreamble = HookAssetLoader.buildConfigPreamble(
            profiles = setOf(HookProfile.NETWORK),
            captureNetworkBodies = true,
        )
        val disabledPreamble = HookAssetLoader.buildConfigPreamble(
            profiles = setOf(HookProfile.NETWORK),
            captureNetworkBodies = false,
        )
        assertTrue(enabledPreamble.contains(""""captureNetworkBodies":true"""))
        assertTrue(disabledPreamble.contains(""""captureNetworkBodies":false"""))
    }
}
