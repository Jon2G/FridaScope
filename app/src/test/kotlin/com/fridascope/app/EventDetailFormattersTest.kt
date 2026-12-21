package com.fridascope.app

import com.fridascope.engine.model.TraceEvent
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class EventDetailFormattersTest {

    @Test
    fun tabsForCategoryReturnsDedicatedTabsPerCategory() {
        assertEquals(
            listOf(EventDetailTab.OVERVIEW, EventDetailTab.REQUEST, EventDetailTab.RESPONSE, EventDetailTab.RAW),
            tabsForCategory("network"),
        )
        assertEquals(
            listOf(EventDetailTab.OVERVIEW, EventDetailTab.FLAGS_PATH, EventDetailTab.RAW),
            tabsForCategory("file"),
        )
        assertEquals(
            listOf(EventDetailTab.OVERVIEW, EventDetailTab.PARAMETERS, EventDetailTab.RAW),
            tabsForCategory("crypto"),
        )
        assertEquals(
            listOf(EventDetailTab.OVERVIEW, EventDetailTab.EXTRAS_PARCEL, EventDetailTab.RAW),
            tabsForCategory("ipc"),
        )
        assertEquals(
            listOf(EventDetailTab.OVERVIEW, EventDetailTab.PARAMETERS, EventDetailTab.RAW),
            tabsForCategory("location"),
        )
        assertEquals(
            listOf(EventDetailTab.OVERVIEW, EventDetailTab.RAW),
            tabsForCategory("lifecycle"),
        )
        assertEquals(
            listOf(EventDetailTab.OVERVIEW, EventDetailTab.RAW),
            tabsForCategory("unknown"),
        )
    }

    @Test
    fun parsesHeadersQueryParamsAndIntentExtras() {
        val headers = parseHeaderLines("Content-Type: application/json\nAuthorization: [REDACTED:AUTHORIZATION]\n")
        assertEquals(
            listOf(
                "Content-Type" to "application/json",
                "Authorization" to "[REDACTED:AUTHORIZATION]",
            ),
            headers,
        )

        val singleReq = extractRequestHeaders(mapOf("header" to "Cookie", "value" to "[REDACTED:COOKIE]"))
        assertEquals(listOf("Cookie" to "[REDACTED:COOKIE]"), singleReq)

        val query = parseQueryParams("https://api.example.com/v1/items?page=2&api_key=[REDACTED:TOKEN]")
        assertEquals(
            listOf("page" to "2", "api_key" to "[REDACTED:TOKEN]"),
            query,
        )

        val extras = parseIntentExtras("token=[REDACTED:TOKEN]\nnote=fixture")
        assertEquals(
            listOf("token" to "[REDACTED:TOKEN]", "note" to "fixture"),
            extras,
        )
    }

    @Test
    fun prettyFormatsCompleteAndTruncatedJsonWithoutThrowing() {
        val pretty = tryPrettyFormatJson("""{"ok":true,"nested":{"token":"[REDACTED:TOKEN]"},"empty":[]}""")
        assertNotNull(pretty)
        assertTrue(pretty.contains("\n  \"ok\": true,"))
        assertTrue(pretty.contains("\"token\": \"[REDACTED:TOKEN]\""))
        assertTrue(pretty.contains("\"empty\": []"))

        // Truncated JSON preview still formats cleanly.
        val truncatedPretty = tryPrettyFormatJson("""{"status":"ok","items":["a","b...""")
        assertNotNull(truncatedPretty)
        assertTrue(truncatedPretty.contains("\n  \"status\": \"ok\","))

        // Non-JSON text returns null.
        assertNull(tryPrettyFormatJson("plain text response"))
        assertNull(tryPrettyFormatJson("<binary: image/png, 2048 bytes>"))
    }

    @Test
    fun decodesPosixOpenFlagsAndClassifiesStorageZones() {
        assertEquals(listOf("O_RDONLY"), decodePosixOpenFlags("0x0"))
        assertEquals(
            listOf("O_RDWR", "O_CREAT", "O_TRUNC", "O_CLOEXEC"),
            decodePosixOpenFlags("0x80242"),
        )
        assertEquals("App Private Sandbox", classifyFileStorageZone("/data/user/0/com.example/files/a.db"))
        assertEquals("Kernel / ProcFS", classifyFileStorageZone("/proc/self/maps"))
        assertEquals("Installed APK / Oat", classifyFileStorageZone("/data/app/base.apk"))
        assertEquals("4.0 KB", formatByteCount("4096"))
        assertEquals("184 B", formatByteCount("184"))
    }

    @Test
    fun formatEventAsJsonHydratesLoadedBodies() {
        val event = TraceEvent(
            t = 1.5,
            category = "network",
            api = "OkHttp.request",
            args = mapOf(
                "method" to "POST",
                "response_body" to "short...",
                "response_body_truncated" to "true",
            ),
            count = 1,
        )
        val json = formatEventAsJson(event, hydratedResponseBody = """{"full":true}""")
        assertTrue(json.contains(""""response_body_truncated": "false""""))
        assertTrue(json.contains("""\"full\":true"""))
    }

    @Test
    fun captureNetworkBodiesPreferenceDefaultsTrueAndPersists() {
        val backing = LinkedHashMap<String, Boolean>()
        val store = object : BooleanPreferenceStore {
            override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
                backing[key] ?: defaultValue

            override fun putBooleanSync(key: String, value: Boolean): Boolean {
                backing[key] = value
                return true
            }
        }
        val prefs = AppPreferences(store)
        assertTrue(prefs.isCaptureNetworkBodiesEnabled())
        assertTrue(prefs.setCaptureNetworkBodies(false))
        assertFalse(prefs.isCaptureNetworkBodiesEnabled())
    }
}
