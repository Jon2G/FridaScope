package com.fridascope.engine

import com.fridascope.engine.redaction.RedactingLogger
import com.fridascope.engine.redaction.SecretRedactor
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class SecretRedactorTest {
    @Test
    fun redactsAuthorizationCookieAndBearerArgs() {
        val args = mapOf(
            "Authorization" to "Bearer SMOKE_SECRET_TOKEN_123",
            "Cookie" to "session=SMOKE_COOKIE_456; theme=dark",
            "Set-Cookie" to "sid=SMOKE_SET_COOKIE_789; HttpOnly",
            "url" to "https://api.example.com/v1/items?token=QUERY_SECRET_1&api_key=QUERY_SECRET_2&page=1",
            "host" to "api.example.com",
        )

        val redacted = SecretRedactor.redactArgs(args)

        assertEquals(SecretRedactor.MARKER_AUTHORIZATION, redacted["Authorization"])
        assertEquals(SecretRedactor.MARKER_COOKIE, redacted["Cookie"])
        assertEquals(SecretRedactor.MARKER_COOKIE, redacted["Set-Cookie"])
        assertEquals("api.example.com", redacted["host"])
        val url = redacted["url"].orEmpty()
        assertFalse(url.contains("QUERY_SECRET_1"))
        assertFalse(url.contains("QUERY_SECRET_2"))
        assertTrue(url.contains("token=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(url.contains("api_key=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(url.contains("page=1"))
    }

    @Test
    fun redactsCustomAuthAndApiHeadersAndMultiDescriptorMaps() {
        val customHeaders = listOf(
            "Api-Key" to "CANARY_API_KEY_1",
            "X-Access-Token" to "CANARY_X_ACCESS_2",
            "X-Token" to "CANARY_X_TOKEN_3",
            "X-Authorization" to "CANARY_X_AUTH_4",
            "X-Auth-Key" to "CANARY_X_AUTH_KEY_5",
            "X-Api-Secret" to "CANARY_X_API_SECRET_6",
            "X-Amz-Security-Token" to "CANARY_AMZ_7",
        )
        for ((headerName, canary) in customHeaders) {
            val paired = SecretRedactor.redactArgs(
                mapOf(
                    "name" to "benign_descriptor",
                    "header" to headerName,
                    "value" to canary,
                )
            )
            assertFalse(paired["value"].orEmpty().contains(canary), "Leaked $headerName in paired map")
            assertTrue(paired["value"].orEmpty().startsWith("[REDACTED:"), "Missing marker for $headerName")

            val inline = SecretRedactor.redactText("$headerName: $canary")
            assertFalse(inline.contains(canary), "Leaked $headerName inline: $inline")
        }
    }

    @Test
    fun redactsCryptoKeysWithCryptoKeyMarkerAndPreservesKeyDescriptorPairing() {
        val cryptoArgs = mapOf(
            "algorithm" to "AES/GCM/NoPadding",
            "raw_key" to "00112233445566778899aabbccddeeff",
            "key_bytes" to "QUJDREVGR0hJSktMTU5PUA==",
            "secret_key" to "CANARY_SECRET_KEY_1",
            "private_key" to "CANARY_PRIVATE_KEY_2",
            "crypto_key" to "CANARY_CRYPTO_KEY_3",
            "iv" to "aabbccddeeff001122334455",
            "nonce" to "99887766554433221100",
            "key_hex" to "deadbeefcafebabe",
            "key_b64" to "3q2+78r+ur4=",
        )
        val redacted = SecretRedactor.redactArgs(cryptoArgs)
        assertEquals("AES/GCM/NoPadding", redacted["algorithm"])
        for (k in listOf("raw_key", "key_bytes", "secret_key", "private_key", "crypto_key", "iv", "nonce", "key_hex", "key_b64")) {
            assertEquals(SecretRedactor.MARKER_CRYPTO_KEY, redacted[k], "Expected MARKER_CRYPTO_KEY for $k")
        }

        // Paired {"key": "Authorization", "value": "..."} must preserve descriptor and redact value
        val pairedAuth = SecretRedactor.redactArgs(
            mapOf(
                "key" to "Authorization",
                "value" to "Bearer CANARY_PAIRED_AUTH",
            )
        )
        assertEquals("Authorization", pairedAuth["key"])
        assertEquals(SecretRedactor.MARKER_AUTHORIZATION, pairedAuth["value"])

        // Paired {"key": "secret_key", "value": "..."} maps value to MARKER_CRYPTO_KEY
        val pairedCrypto = SecretRedactor.redactArgs(
            mapOf(
                "key" to "secret_key",
                "value" to "CANARY_PAIRED_CRYPTO_VAL",
            )
        )
        assertEquals("secret_key", pairedCrypto["key"])
        assertEquals(SecretRedactor.MARKER_CRYPTO_KEY, pairedCrypto["value"])

        // Benign key/value descriptor pair remains untouched
        val benignPair = SecretRedactor.redactArgs(
            mapOf(
                "key" to "theme",
                "value" to "dark",
            )
        )
        assertEquals("theme", benignPair["key"])
        assertEquals("dark", benignPair["value"])
    }

    @Test
    fun redactsIntentExtrasAndNativeBufferPreviews() {
        val intentArgs = SecretRedactor.redactArgs(
            mapOf(
                "action" to "com.example.ACTION_LOGIN",
                "extra_key" to "auth_token",
                "extra_value" to "CANARY_INTENT_TOKEN_1",
                "extra.password" to "CANARY_INTENT_PASS_2",
                "extras" to "Bundle[{extra_token=CANARY_BUNDLE_3, secret_key=CANARY_BUNDLE_KEY_4, page=2}]",
            )
        )
        assertEquals("com.example.ACTION_LOGIN", intentArgs["action"])
        assertEquals("auth_token", intentArgs["extra_key"])
        assertEquals(SecretRedactor.MARKER_TOKEN, intentArgs["extra_value"])
        assertEquals(SecretRedactor.MARKER_SECRET, intentArgs["extra.password"])
        val extrasStr = intentArgs["extras"].orEmpty()
        assertFalse(extrasStr.contains("CANARY_BUNDLE_3"))
        assertFalse(extrasStr.contains("CANARY_BUNDLE_KEY_4"))
        assertTrue(extrasStr.contains("extra_token=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(extrasStr.contains("secret_key=${SecretRedactor.MARKER_CRYPTO_KEY}"))
        assertTrue(extrasStr.contains("page=2"))

        val nativePreview = "POST /v2/auth HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer CANARY_NATIVE_BEARER\r\nCookie: sid=CANARY_NATIVE_COOKIE\r\n\r\n{\"secret_key\":\"CANARY_JSON_KEY\",\"iv\":\"CANARY_JSON_IV\",\"access_token\":\"CANARY_JSON_TOK\"}"
        val nativeArgs = SecretRedactor.redactArgs(
            mapOf(
                "fd" to "17",
                "preview" to nativePreview,
            ),
            maxLength = 512,
        )
        val redactedPreview = nativeArgs["preview"].orEmpty()
        for (canary in listOf("CANARY_NATIVE_BEARER", "CANARY_NATIVE_COOKIE", "CANARY_JSON_KEY", "CANARY_JSON_IV", "CANARY_JSON_TOK")) {
            assertFalse(redactedPreview.contains(canary), "Leaked $canary in native preview: $redactedPreview")
        }
        assertTrue(redactedPreview.contains(SecretRedactor.MARKER_AUTHORIZATION))
        assertTrue(redactedPreview.contains(SecretRedactor.MARKER_COOKIE))
        assertTrue(redactedPreview.contains(SecretRedactor.MARKER_CRYPTO_KEY))
        assertTrue(redactedPreview.contains(SecretRedactor.MARKER_TOKEN))
    }

    @Test
    fun redactsUrlFragmentsFormBodiesCamelCaseAndEscapedJson() {
        val fragmentUrl = "https://app.example.com/cb#access_token=CANARY_FRAG_1&id_token=CANARY_FRAG_2"
        val redactedUrl = SecretRedactor.redactText(fragmentUrl)
        assertFalse(redactedUrl.contains("CANARY_FRAG_1"))
        assertFalse(redactedUrl.contains("CANARY_FRAG_2"))

        val formBody = "password=CANARY_PASS_3&username=jony&token=CANARY_FORM_4"
        val redactedForm = SecretRedactor.redactText(formBody)
        assertFalse(redactedForm.contains("CANARY_PASS_3"))
        assertFalse(redactedForm.contains("CANARY_FORM_4"))
        assertTrue(redactedForm.contains("username=jony"))

        val camelJson = """{"accessToken":"CANARY_CAMEL_5","refreshToken":"CANARY_CAMEL_6","clientSecret":"CANARY_\"ESCAPED\"_7","privateKey":"CANARY_PK_8","sessionId":"CANARY_SID_9","status":"ok"}"""
        val redactedJson = SecretRedactor.redactText(camelJson)
        for (canary in listOf("CANARY_CAMEL_5", "CANARY_CAMEL_6", "CANARY_", "ESCAPED", "CANARY_PK_8", "CANARY_SID_9")) {
            assertFalse(redactedJson.contains(canary), "Leaked $canary in JSON: $redactedJson")
        }
        assertTrue(redactedJson.contains(""""privateKey":"${SecretRedactor.MARKER_CRYPTO_KEY}""""))
        assertTrue(redactedJson.contains(""""status":"ok""""))
    }

    @Test
    fun redactsTruncatedJwtPrefix() {
        val truncatedJwt = "token preview eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
        val redacted = SecretRedactor.redactText(truncatedJwt)
        assertFalse(redacted.contains("eyJhbGciOi"))
        assertTrue(redacted.contains(SecretRedactor.MARKER_TOKEN))
    }

    @Test
    fun redactsBeforeTruncationAcrossLimits() {
        val jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnk5OTMifQ.Y2FuYXJ5OTkzX3NpZw"
        val raw = "prefix_" + "a".repeat(20) + " Authorization: Bearer SMOKE_SECRET_LONG_999 token=$jwt"
        for (limit in listOf(32, 64, 128, 256)) {
            val result = SecretRedactor.redactAndTruncate(raw, maxLength = limit)
            assertTrue(result.length <= limit)
            assertFalse(result.contains("SMOKE_SECRET"), "Leaked secret at limit=$limit: $result")
            assertFalse(result.contains("Y2FuYXJ5"), "Leaked JWT at limit=$limit: $result")
        }
    }

    @Test
    fun redactsDottedIntentExtrasSpaceContainingSecretsAndAuthCookieLines() {
        val extrasLines = listOf(
            "com.example.app.AUTH_TOKEN=CANARY_DOT_TOKEN_1",
            "android.intent.extra.PASSWORD=my CANARY_SPACE_PASS_2",
            "password=correct horse CANARY_SPACE_PASS_3",
            "Authorization=CustomScheme CANARY_CUSTOM_AUTH_4",
            "Cookie=sid=CANARY_COOKIE_LINE_5; theme=dark",
            "Set-Cookie=session=CANARY_SET_COOKIE_6; HttpOnly",
            "com.example.crypto.secret_key=CANARY_DOT_CRYPTO_7",
            "com.example.app.user=alice",
        ).joinToString("\n")

        val redactedArgs = SecretRedactor.redactArgs(
            mapOf(
                "action" to "com.example.app.ACTION_AUTH",
                "extras" to extrasLines,
                "com.example.app.AUTH_TOKEN" to "CANARY_MAP_DOT_8",
                "android.intent.extra.PASSWORD" to "CANARY_MAP_DOT_9",
            ),
            maxLength = 1024,
        )

        val redactedExtras = redactedArgs["extras"].orEmpty()
        for (canary in listOf(
            "CANARY_DOT_TOKEN_1",
            "CANARY_SPACE_PASS_2",
            "CANARY_SPACE_PASS_3",
            "CANARY_CUSTOM_AUTH_4",
            "CANARY_COOKIE_LINE_5",
            "CANARY_SET_COOKIE_6",
            "CANARY_DOT_CRYPTO_7",
        )) {
            assertFalse(redactedExtras.contains(canary), "Leaked $canary in extras: $redactedExtras")
        }
        assertTrue(redactedExtras.contains("com.example.app.AUTH_TOKEN=${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redactedExtras.contains("android.intent.extra.PASSWORD=${SecretRedactor.MARKER_SECRET}"))
        assertTrue(redactedExtras.contains("password=${SecretRedactor.MARKER_SECRET}"))
        assertTrue(redactedExtras.contains("Authorization=${SecretRedactor.MARKER_AUTHORIZATION}"))
        assertTrue(redactedExtras.contains("Cookie=${SecretRedactor.MARKER_COOKIE}"))
        assertTrue(redactedExtras.contains("Set-Cookie=${SecretRedactor.MARKER_COOKIE}"))
        assertTrue(redactedExtras.contains("com.example.crypto.secret_key=${SecretRedactor.MARKER_CRYPTO_KEY}"))
        assertTrue(redactedExtras.contains("com.example.app.user=alice"))

        assertEquals(SecretRedactor.MARKER_TOKEN, redactedArgs["com.example.app.AUTH_TOKEN"])
        assertEquals(SecretRedactor.MARKER_SECRET, redactedArgs["android.intent.extra.PASSWORD"])

        // Also check inline query/Bundle dotted & auth/cookie key=value pairs
        val bundle = "Bundle[{com.example.app.AUTH_TOKEN=CANARY_B1, authorization=CANARY_B2, cookie=CANARY_B3, set-cookie=CANARY_B4, page=1}]"
        val redactedBundle = SecretRedactor.redactText(bundle)
        for (canary in listOf("CANARY_B1", "CANARY_B2", "CANARY_B3", "CANARY_B4")) {
            assertFalse(redactedBundle.contains(canary), "Leaked $canary in bundle: $redactedBundle")
        }
        assertTrue(redactedBundle.contains("page=1"))
    }

    @Test
    fun redactsCustomOkHttpHeadersWithFullMarkerForKeyNameParity() {
        val headersBlock = listOf(
            "Host: api.example.com",
            "X-Custom-Token: CANARY_HDR_1",
            "X-Secret: CANARY_HDR_2",
            "X-Client-Secret: CANARY_HDR_3",
            "X-Custom-Password: CANARY_HDR_4",
            "X-Custom-Api-Key: CANARY_HDR_5",
            "X-Custom-Auth-Key: CANARY_HDR_6",
            "X-Session-Tracker: CANARY_HDR_7",
            "X-Request-Id: req-12345",
        ).joinToString("\r\n")

        val redacted = SecretRedactor.redactText(headersBlock)
        for (i in 1..7) {
            assertFalse(redacted.contains("CANARY_HDR_$i"), "Leaked CANARY_HDR_$i in headers: $redacted")
        }
        assertTrue(redacted.contains("X-Custom-Token: ${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("X-Secret: ${SecretRedactor.MARKER_SECRET}"))
        assertTrue(redacted.contains("X-Client-Secret: ${SecretRedactor.MARKER_SECRET}"))
        assertTrue(redacted.contains("X-Custom-Password: ${SecretRedactor.MARKER_SECRET}"))
        assertTrue(redacted.contains("X-Custom-Api-Key: ${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("X-Custom-Auth-Key: ${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("X-Session-Tracker: ${SecretRedactor.MARKER_TOKEN}"))
        assertTrue(redacted.contains("Host: api.example.com"))
        assertTrue(redacted.contains("X-Request-Id: req-12345"))
    }

    @Test
    fun redactsCompleteAndTruncatedPemPrivateKeyBlocksInNativePreviews() {
        val completePem = buildString {
            append("POST /upload HTTP/1.1\r\n")
            append("Host: vault.example.com\r\n\r\n")
            append("-----BEGIN RSA PRIVATE KEY-----\n")
            append("MIIEpAIBAAKCAQEACANARY_PEM_LINE_1\n")
            append("CANARY_PEM_LINE_2_SECRET_MATERIAL\n")
            append("-----END RSA PRIVATE KEY-----\n")
            append("footer=ok")
        }
        val redactedComplete = SecretRedactor.redactArgs(
            mapOf("fd" to "9", "preview" to completePem),
            maxLength = 512,
        )["preview"].orEmpty()
        assertFalse(redactedComplete.contains("CANARY_PEM_LINE_1"))
        assertFalse(redactedComplete.contains("CANARY_PEM_LINE_2"))
        assertFalse(redactedComplete.contains("BEGIN RSA PRIVATE KEY"))
        assertTrue(redactedComplete.contains(SecretRedactor.MARKER_CRYPTO_KEY))
        assertTrue(redactedComplete.contains("Host: vault.example.com"))
        assertTrue(redactedComplete.contains("footer=ok"))

        val truncatedPem = "SSL_write: -----BEGIN EC PRIVATE KEY-----\nMHcCAQEEICANARY_TRUNCATED_EC_KEY_MATERIAL"
        for (limit in listOf(32, 64, 128, 256)) {
            val redactedTrunc = SecretRedactor.redactAndTruncate(truncatedPem, maxLength = limit)
            assertFalse(redactedTrunc.contains("CANARY_TRUNCATED"), "Leaked PEM at limit=$limit: $redactedTrunc")
            assertFalse(redactedTrunc.contains("MHcCAQEEI"), "Leaked EC key bytes at limit=$limit: $redactedTrunc")
            assertTrue(redactedTrunc.contains("[REDACTED:"), "Missing marker at limit=$limit: $redactedTrunc")
        }
    }

    @Test
    fun loggerRedactsBeforeReachingSink() {
        val recorded = mutableListOf<String>()
        val logger = RedactingLogger { _, _, msg -> recorded.add(msg) }
        logger.info("Test", "Request failed with Authorization: Bearer SMOKE_SECRET_LOG")
        assertEquals(1, recorded.size)
        assertFalse(recorded[0].contains("SMOKE_SECRET_LOG"))
        assertTrue(recorded[0].contains(SecretRedactor.MARKER_AUTHORIZATION))
    }
}
