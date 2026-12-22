package com.fridascope.engine

import com.fridascope.engine.codeshare.CachedCodeShareScript
import com.fridascope.engine.codeshare.CodeShareCatalog
import com.fridascope.engine.codeshare.CodeShareClient
import com.fridascope.engine.codeshare.CodeShareStore
import com.fridascope.engine.hooks.HookAssetLoader
import com.fridascope.engine.jni.NativeSessionCallback
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.transport.ActiveTransportSession
import com.fridascope.engine.transport.FridaTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class CodeShareTest {

    @Test
    fun `parseSlug accepts owner-slug, at-prefix, URLs, and frida CLI flags and rejects invalid input`() {
        assertEquals(
            "ravanmalik13" to "bypass-all-root-detection--methods",
            CodeShareClient.parseSlug("ravanmalik13/bypass-all-root-detection--methods"),
        )
        assertEquals(
            "dzonerzy" to "fridantiroot",
            CodeShareClient.parseSlug("@dzonerzy/fridantiroot"),
        )
        assertEquals(
            "ravanmalik13" to "bypass-all-root-detection--methods",
            CodeShareClient.parseSlug("https://codeshare.frida.re/@ravanmalik13/bypass-all-root-detection--methods/"),
        )
        assertEquals(
            "ravanmalik13" to "bypass-all-root-detection--methods",
            CodeShareClient.parseSlug("frida --codeshare ravanmalik13/bypass-all-root-detection--methods -f com.example.app"),
        )
        assertNull(CodeShareClient.parseSlug(""))
        assertNull(CodeShareClient.parseSlug("../etc/passwd"))
        assertNull(CodeShareClient.parseSlug("owner/slug/extra"))
        assertNull(CodeShareClient.parseSlug("owner/bad slug"))
        assertNull(CodeShareClient.parseSlug(".."))
    }

    @Test
    fun `parseBrowseHtml extracts summaries, likes, views, descriptions, and deduplicates`() {
        val sampleHtml = """
            <html><body>
            <article>
              <h2><a href="https://codeshare.frida.re/@dzonerzy/fridantiroot/">fridantiroot</a></h2>
              <p class="stats"><i class="fa fa-thumbs-o-up"></i> 54 | <i class="fa fa-eye"></i> 200K</p>
              <p>Android anti-root bypass &amp; detection helper.</p>
            </article>
            <article>
              <h2><a href="/@ravanmalik13/bypass-all-root-detection--methods/">Bypass All Root Detection</a></h2>
              <p class="stats"><i class="fa fa-thumbs-o-up"></i> 1 | <i class="fa fa-eye"></i> 42</p>
              <p>Hooks File.exists &amp; Runtime.exec(&quot;su&quot;).</p>
            </article>
            <article>
              <h2><a href="https://codeshare.frida.re/@dzonerzy/fridantiroot/">Duplicate</a></h2>
              <p>Should be deduplicated.</p>
            </article>
            </body></html>
        """.trimIndent()

        val results = CodeShareClient.parseBrowseHtml(sampleHtml)
        assertEquals(2, results.size)
        assertEquals("dzonerzy/fridantiroot", results[0].fullSlug)
        assertEquals("fridantiroot", results[0].title)
        assertEquals("54", results[0].likes)
        assertEquals("200K", results[0].views)
        assertEquals("Android anti-root bypass & detection helper.", results[0].description)

        assertEquals("ravanmalik13/bypass-all-root-detection--methods", results[1].fullSlug)
        assertEquals("Hooks File.exists & Runtime.exec(\"su\").", results[1].description)
    }

    @Test
    fun `fetchProject handles both string and array frida_version plus numeric or string likes`() {
        val client = CodeShareClient(
            httpGet = { url ->
                when {
                    url.endsWith("/api/project/ravanmalik13/bypass-all-root-detection--methods/") -> """
                        {
                          "id": "abc",
                          "project_name": "Bypass All Root Detection",
                          "description": "Root bypass",
                          "frida_version": "17.4.0",
                          "likes": "1",
                          "source": "Java.perform(function() { console.log('ok'); });"
                        }
                    """.trimIndent()
                    url.endsWith("/api/project/enovella/anti-frida-bypass/") -> """
                        {
                          "id": "def",
                          "project_name": "anti-frida-bypass",
                          "description": "Native anti-Frida",
                          "frida_version": ["10.2.1", "10.2.0"],
                          "likes": 15,
                          "source": "Interceptor.attach(Module.findExportByName('libc.so', 'strstr'), {});"
                        }
                    """.trimIndent()
                    else -> error("Unexpected URL: $url")
                }
            },
        )

        val modern = client.fetchProject("ravanmalik13/bypass-all-root-detection--methods").getOrThrow()
        assertEquals("17.4.0", modern.fridaVersion)
        assertEquals("1", modern.likes)
        assertTrue(modern.source.contains("Java.perform"))

        val legacy = client.fetchProject("enovella/anti-frida-bypass").getOrThrow()
        assertEquals("10.2.1", legacy.fridaVersion)
        assertEquals("15", legacy.likes)
        assertTrue(legacy.source.contains("Interceptor.attach"))
    }

    @Test
    fun `CodeShareStore persists, toggles, updates, and deletes scripts atomically`() {
        val dir = Files.createTempDirectory("fridascope-codeshare-test").toFile()
        try {
            val store = CodeShareStore(dir)
            assertTrue(store.listScripts().isEmpty())

            val s1 = CachedCodeShareScript(
                owner = "ravanmalik13",
                slug = "bypass-all-root-detection--methods",
                projectName = "Bypass All Root Detection",
                source = "console.log('one');",
                enabled = true,
            )
            val s2 = CachedCodeShareScript(
                owner = "dzonerzy",
                slug = "fridantiroot",
                projectName = "fridantiroot",
                source = "console.log('two');",
                enabled = false,
            )

            store.saveScript(s1)
            store.saveScript(s2)

            val reloaded = CodeShareStore(dir)
            assertEquals(2, reloaded.listScripts().size)
            assertEquals(listOf("ravanmalik13/bypass-all-root-detection--methods"), reloaded.getEnabledScripts().map { it.fullSlug })

            reloaded.setEnabled("dzonerzy/fridantiroot", true)
            assertEquals(2, reloaded.getEnabledScripts().size)

            reloaded.deleteScript("ravanmalik13/bypass-all-root-detection--methods")
            assertNull(reloaded.getScript("ravanmalik13/bypass-all-root-detection--methods"))
            assertNotNull(reloaded.getScript("dzonerzy/fridantiroot"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `HookAssetLoader and TraceEngine compose CodeShare appendix, record slugs, and capture console log events`() {
        val script = CachedCodeShareScript(
            owner = "ravanmalik13",
            slug = "bypass-all-root-detection--methods",
            projectName = "Bypass All Root Detection",
            source = "console.log('root bypass active');",
            enabled = true,
        )
        val appendix = HookAssetLoader.buildCodeShareAppendix(listOf(script))
        assertTrue(appendix.contains("__FRIDASCOPE_PREPARE_CODESHARE__"))
        assertTrue(appendix.contains("__FRIDASCOPE_NOTIFY_CODESHARE__"))
        assertTrue(appendix.contains("ravanmalik13/bypass-all-root-detection--methods"))
        assertTrue(appendix.contains("console.log('root bypass active');"))

        var capturedScript = ""
        var capturedCallback: NativeSessionCallback? = null
        val transport = object : FridaTransport {
            override fun fridaVersion(): String = "17.32.1"
            override fun pingServer(address: String): String = "ok"
            override fun startSession(
                address: String,
                packageName: String,
                attachMode: AttachMode,
                scriptSource: String,
                callback: NativeSessionCallback,
            ): ActiveTransportSession {
                capturedScript = scriptSource
                capturedCallback = callback
                return object : ActiveTransportSession {
                    override val pid: Int = 4242
                    override fun postMessage(messageJson: String) = Unit
                    override fun close() = Unit
                }
            }
        }

        val engine = TraceEngine(
            transport = transport,
            scriptLoaderWithFullOptions = { _, _, _ -> "// base agent\n" },
        )

        val result = engine.startTrace(
            packageName = "com.example.app",
            attachMode = AttachMode.SPAWN,
            profiles = setOf(HookProfile.LIFECYCLE),
            codeShareScripts = listOf(script),
        )
        assertTrue(result.isSuccess)
        assertTrue(capturedScript.contains("// base agent"))
        assertTrue(capturedScript.contains("ravanmalik13/bypass-all-root-detection--methods"))
        assertEquals(
            listOf("ravanmalik13/bypass-all-root-detection--methods"),
            engine.state.value.codeShareScripts,
        )

        // Simulate console.log emitted from CodeShare script
        capturedCallback?.onScriptMessage("""{"type":"log","level":"info","payload":"[RootBypass] File.exists bypassed"}""")
        val report = engine.stopTrace()
        assertNotNull(report)
        assertEquals(listOf("ravanmalik13/bypass-all-root-detection--methods"), report!!.codeShareScripts)
        val logEvent = report.events.firstOrNull { it.category == "codeshare" && it.api == "CodeShare.log" }
        assertNotNull(logEvent)
        assertEquals("[RootBypass] File.exists bypassed", logEvent!!.args["message"])
    }

    @Test
    fun `recommended catalog includes user requested ravanmalik13 root bypass script`() {
        assertFalse(CodeShareCatalog.RECOMMENDED.isEmpty())
        assertTrue(
            CodeShareCatalog.RECOMMENDED.any {
                it.fullSlug == "ravanmalik13/bypass-all-root-detection--methods"
            },
        )
    }
}
