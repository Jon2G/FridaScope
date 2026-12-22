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

    @Test
    fun `TraceEngine attributes async, sync, and compile-time Frida script errors to the exact failing script`() {
        val scriptA = CachedCodeShareScript(
            owner = "alice",
            slug = "script-a",
            projectName = "Script A",
            source = "var a = 1;\nvar b = 2;\nconsole.log(a + b);",
            enabled = true,
        )
        val scriptB = CachedCodeShareScript(
            owner = "bob",
            slug = "broken-b",
            projectName = "Broken B",
            source = "setTimeout(function() {\n  nonExistentFn();\n}, 10);",
            enabled = true,
        )
        val baseScript = "// line 1\n// line 2\n// line 3\n"
        val composed = HookAssetLoader.composeWithCodeShare(baseScript, listOf(scriptA, scriptB))
        val segB = composed.sourceMap.segments.first { it.codeShareSlug == "bob/broken-b" }
        val targetGlobalLine = segB.startLine + 1 // local line 2 ("  nonExistentFn();")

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
                capturedCallback = callback
                return object : ActiveTransportSession {
                    override val pid: Int = 9999
                    override fun postMessage(messageJson: String) = Unit
                    override fun close() = Unit
                }
            }
        }

        val engine = TraceEngine(
            transport = transport,
            scriptLoaderWithFullOptions = { _, _, _ -> baseScript },
        )

        assertTrue(
            engine.startTrace(
                packageName = "com.example.app",
                attachMode = AttachMode.SPAWN,
                profiles = setOf(HookProfile.LIFECYCLE),
                codeShareScripts = listOf(scriptA, scriptB),
            ).isSuccess,
        )

        // 1. Async Frida error with lineNumber inside bob/broken-b
        capturedCallback?.onScriptMessage(
            """{"type":"error","description":"ReferenceError: nonExistentFn is not defined","lineNumber":$targetGlobalLine,"stack":"ReferenceError: nonExistentFn is not defined\n    at <anonymous> (/script1.js:$targetGlobalLine)"}""",
        )
        // 2. Sync CodeShare error sent via script_error payload from alice/script-a
        capturedCallback?.onScriptMessage(
            """{"type":"send","payload":{"kind":"script_error","script":"alice/script-a","detail":"TypeError: boom"}}""",
        )
        // 3. Built-in agent error on line 2
        capturedCallback?.onScriptMessage(
            """{"type":"error","description":"Error: builtin fault","lineNumber":2,"stack":"Error: builtin fault\n    at /script1.js:2"}""",
        )

        val report = engine.stopTrace()
        assertNotNull(report)
        val scriptErrors = report!!.detections.filter { it.kind == "script-error" }
        assertEquals(3, scriptErrors.size)
        assertEquals("CodeShare: bob/broken-b", scriptErrors[0].signal)
        assertTrue(scriptErrors[0].detail.startsWith("line 2:"))
        assertEquals("CodeShare: alice/script-a", scriptErrors[1].signal)
        assertTrue(scriptErrors[1].detail.contains("TypeError: boom"))
        assertEquals(HookAssetLoader.BUILTIN_SCRIPT_NAME, scriptErrors[2].signal)
        assertTrue(scriptErrors[2].detail.startsWith("line 2:"))

        // Async CodeShare error also surfaces as a codeshare event
        val csErrEvent = report.events.firstOrNull { it.category == "codeshare" && it.api == "CodeShare.error" }
        assertNotNull(csErrEvent)
        assertEquals("bob/broken-b", csErrEvent!!.args["script"])
        assertEquals("2", csErrEvent.args["line"])

        // 4. Error thrown inside bundled frida-java-bridge (lineNumber inside builtin segment)
        //    when called from CodeShare script B must still attribute to CodeShare: bob/broken-b!
        val bridgeThrowAttr = composed.sourceMap.resolve(
            lineNumber = 2,
            stack = """
                Error: BufferedInputStream(): argument types do not match any of:
                    at throwOverloadError (/fridascope-agent.js:2:20)
                    at value (/fridascope-agent.js:3:10)
                    at <anonymous> (/fridascope-agent.js:$targetGlobalLine:15)
            """.trimIndent(),
            description = "Error: BufferedInputStream(): argument types do not match",
        )
        assertEquals("CodeShare: bob/broken-b", bridgeThrowAttr.scriptName)
        assertTrue(bridgeThrowAttr.isCodeShare)
        assertEquals("bob/broken-b", bridgeThrowAttr.codeShareSlug)
        assertEquals(2, bridgeThrowAttr.localLine)
    }
}
