package com.fridascope.app

import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceStatus
import org.junit.Assert.assertEquals
import org.junit.Test

class CodeShareUiHelpersTest {

    @Test
    fun `resolveDisplayedCodeShareSlugs prioritizes saved session over live and library`() {
        val saved = SessionReport(
            sessionId = "s1",
            packageName = "com.example.app",
            startedAt = "2026-12-21T00:00:00Z",
            codeShareScripts = listOf("dzonerzy/fridantiroot"),
        )
        val live = EngineSnapshot(
            status = TraceStatus.RUNNING,
            codeShareScripts = listOf("ravanmalik13/bypass-all-root-detection--methods"),
        )
        val library = listOf(
            CachedCodeShareScript(
                owner = "owen800q",
                slug = "okhttp3-interceptor",
                projectName = "OkHttp3",
                source = "console.log(1);",
                enabled = true,
            ),
        )

        assertEquals(
            listOf("dzonerzy/fridantiroot"),
            resolveDisplayedCodeShareSlugs(saved, live, library),
        )
    }

    @Test
    fun `resolveDisplayedCodeShareSlugs uses engine snapshot when running and enabled library when idle`() {
        val library = listOf(
            CachedCodeShareScript(
                owner = "ravanmalik13",
                slug = "bypass-all-root-detection--methods",
                projectName = "Bypass All Root",
                source = "console.log(1);",
                enabled = true,
            ),
            CachedCodeShareScript(
                owner = "dzonerzy",
                slug = "aesinfo",
                projectName = "AES Info",
                source = "console.log(2);",
                enabled = false,
            ),
        )

        val running = EngineSnapshot(
            status = TraceStatus.RUNNING,
            codeShareScripts = listOf("enovella/anti-frida-bypass"),
        )
        assertEquals(
            listOf("enovella/anti-frida-bypass"),
            resolveDisplayedCodeShareSlugs(null, running, library),
        )

        val idle = EngineSnapshot(status = TraceStatus.IDLE)
        assertEquals(
            listOf("ravanmalik13/bypass-all-root-detection--methods"),
            resolveDisplayedCodeShareSlugs(null, idle, library),
        )
    }
}
