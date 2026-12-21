package com.fridascope.engine

import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.persistence.SessionStore
import com.fridascope.engine.redaction.RedactingLogger
import com.fridascope.engine.redaction.SecretRedactor
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class RedactionAdversarialTest {
    companion object {
        private const val CANARY_AUTH = "CANARY_AUTH_991"
        private const val CANARY_COOKIE = "CANARY_COOKIE_992"
        private const val CANARY_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnk5OTMifQ.Y2FuYXJ5OTkzX3NpZw"
        private const val CANARY_KEY = "CANARY_KEY_994"
        private val PHASE3_CANARIES = listOf(
            CANARY_AUTH,
            CANARY_COOKIE,
            CANARY_JWT,
            "eyJhbGciOiJIUzI1NiJ9",
            "Y2FuYXJ5OTkz",
            CANARY_KEY,
        )
    }

    private class FakeTransport : FridaTransport {
        var lastCallback: NativeSessionCallback? = null

        override fun fridaVersion(): String = "17.32.1-test"
        override fun pingServer(address: String): String = "ok:1"

        override fun startSession(
            address: String,
            packageName: String,
            attachMode: AttachMode,
            scriptSource: String,
            callback: NativeSessionCallback,
        ): ActiveTransportSession {
            lastCallback = callback
            return object : ActiveTransportSession {
                override val pid: Int = 9001
                override fun postMessage(messageJson: String) {}
                override fun close() {}
            }
        }
    }

    @Test
    fun redactsMixedCaseHttpHeadersMultiCookieAndRawSslBuffers() {
        val rawHttp = buildString {
            append("POST /v2/checkout HTTP/1.1\r\n")
            append("Host: api.starbucks.com\r\n")
            append("aUtHoRiZaTiOn: Bearer $CANARY_AUTH\r\n")
            append("pRoXy-AuThOrIzAtIoN: Basic CANARY_PROXY_1\r\n")
            append("Cookie: a=CANARY_MULTI_A; b=CANARY_MULTI_B; sid=$CANARY_COOKIE\r\n")
            append("sEt-CoOkIe: refresh=CANARY_SET_1; Path=/; HttpOnly\r\n")
            append("x-ApI-kEy: CANARY_MIXED_API_KEY\r\n")
            append("X-Auth-Token: CANARY_AUTH_TOK\r\n")
            append("X-CSRF-Token: CANARY_CSRF_TOK\r\n")
            append("X-Session-Alpha: CANARY_SESS_ALPHA\r\n")
            append("X-Custom-Secret: CANARY_CUSTOM_SEC\r\n")
            append("Content-Type: application/json\r\n\r\n")
            append("""{"status":"ok"}""")
        }

        val redacted = SecretRedactor.redactText(rawHttp)
        for (canary in listOf(
            CANARY_AUTH,
            "CANARY_PROXY_1",
            "CANARY_MULTI_A",
            "CANARY_MULTI_B",
            CANARY_COOKIE,
            "CANARY_SET_1",
            "CANARY_MIXED_API_KEY",
            "CANARY_AUTH_TOK",
            "CANARY_CSRF_TOK",
            "CANARY_SESS_ALPHA",
            "CANARY_CUSTOM_SEC",
        )) {
            assertFalse(redacted.contains(canary), "Leaked $canary in raw HTTP buffer:\n$redacted")
        }
        assertTrue(redacted.contains("aUtHoRiZaTiOn: ${SecretRedactor.MARKER_AUTHORIZATION}"))
        assertTrue(redacted.contains("pRoXy-AuThOrIzAtIoN: ${SecretRedactor.MARKER_AUTHORIZATION}"))
        assertTrue(redacted.contains("Cookie: ${SecretRedactor.MARKER_COOKIE}"))
        assertTrue(redacted.contains("sEt-CoOkIe: ${SecretRedactor.MARKER_COOKIE}"))
        assertTrue(redacted.contains("x-ApI-kEy: ${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("X-Session-Alpha: ${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("X-Custom-Secret: ${SecretRedactor.MARKER_SECRET}"))
        assertTrue(redacted.contains("Host: api.starbucks.com"))
        assertTrue(redacted.contains("Content-Type: application/json"))
    }

    @Test
    fun redactsBinaryPrefixedNativeSendBuffers() {
        val binaryPrefixedHttp =
            "\u0000\u0001\u0002POST /login HTTP/1.1\r\nAuthorization: Bearer CANARY_BIN_1\r\nCookie: sid=CANARY_BIN_2\r\n\r\n"
        val redacted1 = SecretRedactor.redactText(binaryPrefixedHttp)
        assertFalse(redacted1.contains("CANARY_BIN_1"))
        assertFalse(redacted1.contains("CANARY_BIN_2"))
        assertTrue(redacted1.contains(SecretRedactor.MARKER_AUTHORIZATION))
        assertTrue(redacted1.contains(SecretRedactor.MARKER_COOKIE))

        val immediateBinaryPrefix = "\u0000\u0001\u0007Authorization: Bearer CANARY_BIN_3\u0000trailing"
        val redacted2 = SecretRedactor.redactText(immediateBinaryPrefix)
        assertFalse(redacted2.contains("CANARY_BIN_3"))
        assertTrue(redacted2.contains(SecretRedactor.MARKER_AUTHORIZATION))

        val binaryPrefixedBearer = "\u0000\u0002Bearer CANARY_BIN_4"
        val redacted3 = SecretRedactor.redactText(binaryPrefixedBearer)
        assertFalse(redacted3.contains("CANARY_BIN_4"))
        assertTrue(redacted3.contains(SecretRedactor.MARKER_AUTHORIZATION))
    }

    @Test
    fun redactsUrlEncodedRedirectParamsBase64TokensAndUrlUserinfo() {
        val base64Query = "https://api.starbucks.com/v1/auth?token=YWJj%2Bdef%3D%3D&api_key=U0VDUkVUX0JBU0U2NA==&page=2"
        val redacted1 = SecretRedactor.redactText(base64Query)
        assertFalse(redacted1.contains("YWJj"))
        assertFalse(redacted1.contains("U0VDUkVUX0JBU0U2NA"))
        assertTrue(redacted1.contains("token=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted1.contains("api_key=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted1.contains("page=2"))

        val nestedRedirect =
            "https://login.example.com/cb?redirect=https%3A%2F%2Fx%3Faccess_token%3DCANARY_ENC_SECRET%26ok%3D1"
        val redacted2 = SecretRedactor.redactText(nestedRedirect)
        assertFalse(redacted2.contains("CANARY_ENC_SECRET"), "Leaked URL-encoded access_token: $redacted2")
        assertTrue(redacted2.contains("access_token%3D${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted2.contains("%26ok%3D1"))

        val encodedBearer = "https://api.example.com/x?note=Bearer%20CANARY_BENC_99&lang=en-US"
        val redacted3 = SecretRedactor.redactText(encodedBearer)
        assertFalse(redacted3.contains("CANARY_BENC_99"), "Leaked Bearer%20 secret: $redacted3")
        assertTrue(redacted3.contains(SecretRedactor.MARKER_AUTHORIZATION))
        assertTrue(redacted3.contains("lang=en-US"))

        val userInfoUrl = "https://alice:CANARY_USERINFO_PASS@api.example.com/v1/orders"
        val redacted4 = SecretRedactor.redactText(userInfoUrl)
        assertFalse(redacted4.contains("CANARY_USERINFO_PASS"))
        assertTrue(redacted4.contains("https://alice:${SecretRedactor.MARKER_SECRET}@api.example.com/v1/orders"))
    }

    @Test
    fun redactsTruncatedJsonFragmentsAndNestedEscapedJson() {
        val truncatedTokenJson = """{"access_token":"CANARY_CUT_MID_TOKEN..."""
        val redacted1 = SecretRedactor.redactText(truncatedTokenJson)
        assertFalse(redacted1.contains("CANARY_CUT_MID_TOKEN"))
        assertTrue(redacted1.contains(""""access_token":"${SecretRedactor.MARKER_TOKEN}"""))

        val truncatedAuthJson = """{"Authorization":"Bearer CANARY_CUT_AUTH"""
        val redacted2 = SecretRedactor.redactText(truncatedAuthJson)
        assertFalse(redacted2.contains("CANARY_CUT_AUTH"))
        assertTrue(redacted2.contains(""""Authorization":"${SecretRedactor.MARKER_AUTHORIZATION}"""))

        val nestedJson =
            """{"outer":{"refreshToken":"CANARY_NESTED_RT","raw_key":"$CANARY_KEY","nested":{"com.example.AUTH_TOKEN":"CANARY_NESTED_DOT"}},"status":"ok"}"""
        val redacted3 = SecretRedactor.redactText(nestedJson)
        for (canary in listOf("CANARY_NESTED_RT", CANARY_KEY, "CANARY_NESTED_DOT")) {
            assertFalse(redacted3.contains(canary), "Leaked $canary in nested JSON: $redacted3")
        }
        assertTrue(redacted3.contains(""""status":"ok""""))

        val escapedJson = """{"payload":"{\"access_token\":\"CANARY_ESCAPED_INNER\",\"ok\":\"true\"}"}"""
        val redacted4 = SecretRedactor.redactText(escapedJson)
        assertFalse(redacted4.contains("CANARY_ESCAPED_INNER"), "Leaked escaped JSON secret: $redacted4")
        assertTrue(redacted4.contains(SecretRedactor.MARKER_TOKEN))
    }

    @Test
    fun redactsNestedAndroidBundleStringsAndDottedIntentExtras() {
        val nestedBundle =
            "Bundle[{authorization=Bearer $CANARY_AUTH, nested=Bundle[{token=CANARY_BUNDLE_T2, api_key=CANARY_BUNDLE_K3, com.example.AUTH_TOKEN=CANARY_BUNDLE_DOT4}], ok=true}]"
        val redacted = SecretRedactor.redactText(nestedBundle)
        for (canary in listOf(CANARY_AUTH, "CANARY_BUNDLE_T2", "CANARY_BUNDLE_K3", "CANARY_BUNDLE_DOT4")) {
            assertFalse(redacted.contains(canary), "Leaked $canary in nested Bundle: $redacted")
        }
        assertTrue(redacted.contains("authorization=${SecretRedactor.MARKER_AUTHORIZATION}"))
        assertTrue(redacted.contains("token=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("api_key=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("com.example.AUTH_TOKEN=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("ok=true"))
    }

    @Test
    fun redactsCryptoKeysIvsPemBlocksAndContextScopedHighEntropyTokens() {
        val cryptoArgs = SecretRedactor.redactArgs(
            mapOf(
                "api" to "SecretKeySpec.<init>",
                "algorithm" to "AES/GCM/NoPadding",
                "raw_key" to CANARY_KEY,
                "key_bytes" to "00112233445566778899aabbccddeeff",
                "iv" to "aabbccddeeff001122334455",
                "nonce" to "ffeeddccbbaa998877665544",
                "preview" to "EVP_EncryptInit_ex -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BCANARY_PEM\n-----END PRIVATE KEY-----",
            )
        )
        assertEquals("AES/GCM/NoPadding", cryptoArgs["algorithm"])
        assertEquals(SecretRedactor.MARKER_CRYPTO_KEY, cryptoArgs["raw_key"])
        assertEquals(SecretRedactor.MARKER_CRYPTO_KEY, cryptoArgs["key_bytes"])
        assertEquals(SecretRedactor.MARKER_CRYPTO_KEY, cryptoArgs["iv"])
        assertEquals(SecretRedactor.MARKER_CRYPTO_KEY, cryptoArgs["nonce"])
        assertFalse(cryptoArgs["preview"].orEmpty().contains("CANARY_PEM"))
        assertTrue(cryptoArgs["preview"].orEmpty().contains(SecretRedactor.MARKER_CRYPTO_KEY))

        val highEntropyText =
            "X-Auth-Header: aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW== | X-Hmac-Digest: 9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c | gh=ghp_1234567890abcdefghijklmnopQRST"
        val redactedEntropy = SecretRedactor.redactText(highEntropyText)
        assertFalse(redactedEntropy.contains("aB3dE6fG9hI2jK5lM8nO1pQ4rS7tU0vW"))
        assertFalse(redactedEntropy.contains("9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"))
        assertFalse(redactedEntropy.contains("ghp_1234567890"))
        assertTrue(redactedEntropy.contains(SecretRedactor.MARKER_TOKEN))
    }

    @Test
    fun phase3CanaryCorpusZeroLeakAcrossTruncationLimitsAndFullEnginePipeline() {
        // 1) Sweep across truncation limits 32, 64, 128, 256 with secrets across boundaries
        val boundaryPayloads = listOf(
            "prefix_" + "x".repeat(15) + " Authorization: Bearer $CANARY_AUTH",
            "prefix_" + "x".repeat(25) + " Cookie: sid=$CANARY_COOKIE",
            "prefix_" + "x".repeat(20) + " token=$CANARY_JWT",
            "prefix_" + "x".repeat(18) + " raw_key=$CANARY_KEY",
            "Authorization: Bearer $CANARY_AUTH\r\nCookie: sid=$CANARY_COOKIE\r\ntoken=$CANARY_JWT\r\nraw_key=$CANARY_KEY",
        )
        for (limit in listOf(32, 64, 128, 256)) {
            for (payload in boundaryPayloads) {
                val out = SecretRedactor.redactAndTruncate(payload, maxLength = limit)
                assertTrue(out.length <= limit, "Exceeded limit=$limit: len=${out.length}")
                for (canary in PHASE3_CANARIES) {
                    assertFalse(out.contains(canary), "Leaked $canary at limit=$limit in '$out'")
                }
            }
        }

        // 2) End-to-end through TraceEngine -> logs, detections, live EngineSnapshot, and persisted SessionStore JSON
        val dir = Files.createTempDirectory("fridascope-phase3-redaction-").toFile()
        try {
            val store = SessionStore(dir)
            val fake = FakeTransport()
            val logs = mutableListOf<String>()
            val logger = RedactingLogger { _, _, msg -> logs.add(msg) }
            val engine = TraceEngine(
                transport = fake,
                logger = logger,
                scriptLoader = { "// stub" },
                sessionStore = store,
                checkpointIntervalMs = 60_000L,
            )

            // Verify RedactingLogger.error(tag, message, throwable) redacts exception message + cause
            val cause = IllegalStateException("Cookie: sid=$CANARY_COOKIE")
            val topErr = RuntimeException("Auth failed for Bearer $CANARY_AUTH with $CANARY_JWT", cause)
            logger.error("TestTag", "Upload failed raw_key=$CANARY_KEY", topErr)

            val sessionId = engine.startTrace("com.fridascope.fixture", AttachMode.SPAWN, HookProfile.ALL).getOrThrow()
            val cb = assertNotNull(fake.lastCallback)

            // Network event with Authorization + Cookie + JWT query param
            cb.onScriptMessage(
                """
                {
                  "type": "send",
                  "payload": {
                    "kind": "event",
                    "category": "network",
                    "api": "OkHttp.enqueue",
                    "args": {
                      "url": "https://api.starbucks.com/v1/me?token=$CANARY_JWT&page=1",
                      "host": "api.starbucks.com",
                      "Authorization": "Bearer $CANARY_AUTH",
                      "Cookie": "sid=$CANARY_COOKIE"
                    }
                  }
                }
                """.trimIndent()
            )
            // Crypto event with raw AES key
            cb.onScriptMessage(
                """
                {
                  "type": "send",
                  "payload": {
                    "kind": "event",
                    "category": "crypto",
                    "api": "SecretKeySpec.<init>",
                    "args": {
                      "algorithm": "AES",
                      "raw_key": "$CANARY_KEY"
                    }
                  }
                }
                """.trimIndent()
            )
            // Frida console.log, script error (description + stack), hook warning, and detection probe with canaries
            cb.onScriptMessage("""{"type":"log","payload":"debug Authorization: Bearer $CANARY_AUTH"}""")
            cb.onScriptMessage(
                """{"type":"error","description":"Hook failed token=$CANARY_JWT","stack":"Error: Cookie: sid=$CANARY_COOKIE\n at hook.js:12"}"""
            )
            cb.onScriptMessage("""{"type":"send","payload":{"kind":"warning","message":"warn raw_key=$CANARY_KEY"}}""")
            cb.onScriptMessage(
                """{"type":"send","payload":{"kind":"detection","detection_kind":"frida-probe","signal":"openat","detail":"Bearer $CANARY_AUTH"}}"""
            )

            // Assert live EngineSnapshot contains zero canaries
            val liveSnap = engine.state.value
            val liveDump = liveSnap.events.toString() + liveSnap.detections.toString() + liveSnap.summary.toString()
            for (canary in PHASE3_CANARIES) {
                assertFalse(liveDump.contains(canary), "Leaked $canary in live EngineSnapshot")
            }

            // Stop and verify persisted SessionStore JSON + exported JSON + all logs
            val report = assertNotNull(engine.stopTrace())
            val persistedJson = store.sessionFile(sessionId).readText(Charsets.UTF_8)
            val exportedJson = assertNotNull(engine.exportReportJson())
            val allLogs = logs.joinToString("\n")

            for (canary in PHASE3_CANARIES) {
                assertFalse(allLogs.contains(canary), "Leaked $canary in logs:\n$allLogs")
                assertFalse(exportedJson.contains(canary), "Leaked $canary in exportedJson")
                assertFalse(persistedJson.contains(canary), "Leaked $canary in persistedJson")
            }

            val markerRegex = Regex("""\[REDACTED:(AUTHORIZATION|COOKIE|TOKEN|CRYPTO_KEY)]""")
            val persistedMarkerMatches = markerRegex.findAll(persistedJson).toList()
            assertTrue(
                persistedMarkerMatches.size >= 4,
                "Expected >= 4 redaction markers in persisted JSON, got ${persistedMarkerMatches.size}",
            )
            assertTrue(persistedJson.contains(SecretRedactor.MARKER_AUTHORIZATION))
            assertTrue(persistedJson.contains(SecretRedactor.MARKER_COOKIE))
            assertTrue(persistedJson.contains(SecretRedactor.MARKER_TOKEN))
            assertTrue(persistedJson.contains(SecretRedactor.MARKER_CRYPTO_KEY))
            assertEquals(2, report.events.size)
            assertTrue(report.summary.hosts.contains("api.starbucks.com"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun benignApiFixtureSetHasZeroFalsePositives() {
        val benignStrings = listOf(
            "com.starbucks.mx",
            "com.fridascope.fixture",
            "HttpURLConnection.getResponseCode",
            "Cipher.getInstance",
            "api.starbucks.com",
            "127.0.0.1",
            "550e8400-e29b-41d4-a716-446655440000",
            "https://api.starbucks.com/v1/menu?page=2&lang=en-US&sort=asc",
            """{"status":"ok","items":42,"requestId":"550e8400-e29b-41d4-a716-446655440000"}""",
            "X-Request-Id: 550e8400-e29b-41d4-a716-446655440000",
            "X-Auth-Mode: oauth2_pkce",
        )
        for (benign in benignStrings) {
            val out = SecretRedactor.redactAndTruncate(benign, maxLength = 256)
            assertEquals(benign, out, "False positive on benign string: '$benign' -> '$out'")
            assertFalse(out.contains("[REDACTED:"), "Unexpected redaction marker in '$out'")
        }

        val benignArgs = mapOf(
            "package" to "com.starbucks.mx",
            "api" to "HttpURLConnection.getResponseCode",
            "host" to "api.starbucks.com",
            "url" to "https://api.starbucks.com/v1/menu?page=2&lang=en-US&sort=asc",
            "requestId" to "550e8400-e29b-41d4-a716-446655440000",
            "body" to """{"status":"ok","items":42,"requestId":"550e8400-e29b-41d4-a716-446655440000"}""",
        )
        val redactedArgs = SecretRedactor.redactArgs(benignArgs)
        assertEquals(benignArgs, redactedArgs, "False positive in benign args map: $redactedArgs")
    }
}
