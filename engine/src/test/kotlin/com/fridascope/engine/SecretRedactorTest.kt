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
    fun loggerRedactsBeforeReachingSink() {
        val recorded = mutableListOf<String>()
        val logger = RedactingLogger { _, _, msg -> recorded.add(msg) }
        logger.info("Test", "Request failed with Authorization: Bearer SMOKE_SECRET_LOG")
        assertEquals(1, recorded.size)
        assertFalse(recorded[0].contains("SMOKE_SECRET_LOG"))
        assertTrue(recorded[0].contains(SecretRedactor.MARKER_AUTHORIZATION))
    }
}
