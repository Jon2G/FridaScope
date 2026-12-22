package com.fridascope.app.ssl

import com.fridascope.app.root.ShellCommandResult
import com.fridascope.engine.ssl.LocalCaGenerator
import com.fridascope.engine.ssl.LocalCaStore
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SslCertInstallManagerTest {

    private val sampleDerSha = "a".repeat(64)
    private val samplePemSha = "b".repeat(64)
    private val otherSha = "c".repeat(64)
    private val sampleCertName = "1a2b3c4d.0"

    private class FakeRootShellRunner(
        private val handler: (String, Long) -> ShellCommandResult = { _, _ ->
            ShellCommandResult(exitCode = 0, stdout = "", stderr = "")
        },
    ) : RootShellRunner {
        val commands = mutableListOf<String>()
        val timeouts = mutableListOf<Long>()

        override fun run(command: String, timeoutMs: Long): ShellCommandResult {
            commands += command
            timeouts += timeoutMs
            return handler(command, timeoutMs)
        }
    }

    // -------------------------------------------------------------------------
    // 1. Strict Input Validation (Shell Injection & Path Traversal Guards)
    // -------------------------------------------------------------------------

    @Test
    fun validation_rejectsMalformedAndInjectedCertFilenames() {
        val badNames = listOf(
            "",
            "1a2b3c4d",
            "1a2b3c4.0",
            "1a2b3c4d5.0",
            "1A2B3C4D.0",
            "1a2b3c4d.1",
            "../1a2b3c4d.0",
            "1a2b3c4d.0; id",
            "1a2b3c4d.0 && rm -rf /",
            "1a2b3c4d.0\nid",
            "\$(id).0",
            "'1a2b3c4d.0'",
        )

        val shell = FakeRootShellRunner()
        val manager = SslCertInstallManager(rootShell = shell)

        for (bad in badNames) {
            assertFalse(SslCertInstallManager.isValidCertFileName(bad), "Should reject filename: $bad")
            assertFailsWith<IllegalArgumentException> {
                SslCertInstallManager.buildSystemInstallCommand("/data/local/tmp/ca.pem", bad, true)
            }
            assertFailsWith<IllegalArgumentException> {
                SslCertInstallManager.buildSystemRemoveCommand(bad)
            }
            assertFailsWith<IllegalArgumentException> {
                SslCertInstallManager.buildEnvironmentProbeCommand(bad)
            }
            assertTrue(manager.removeFromUserStoreRoot(bad).isFailure)
            assertTrue(manager.removeFromSystemStore(bad).isFailure)
        }

        assertTrue(shell.commands.isEmpty(), "Shell must never be invoked on invalid cert filenames")
    }

    @Test
    fun validation_rejectsUnsafeUnixPathsAndTraversal() {
        val badPaths = listOf(
            "",
            "relative/ca.pem",
            "/data/local/tmp/ca.pem; rm -rf /",
            "/data/local/tmp/\$(whoami).pem",
            "/data/local/tmp/`id`.pem",
            "/data/local/tmp/ca with space.pem",
            "/data/local/tmp/ca'quote.pem",
            "/data/local/tmp/../etc/passwd",
            "/data/local/tmp/ca.pem\nid",
            "/data//local/tmp/ca.pem",
        )

        for (bad in badPaths) {
            assertFalse(SslCertInstallManager.isSafeUnixPath(bad), "Should reject path: $bad")
            assertFailsWith<IllegalArgumentException> {
                SslCertInstallManager.buildSystemInstallCommand(bad, sampleCertName, true)
            }
            assertFailsWith<IllegalArgumentException> {
                SslCertInstallManager.buildStageDerCommand(bad)
            }
        }

        assertTrue(SslCertInstallManager.isSafeUnixPath("/data/user/0/com.fridascope.app/files/ssl/ca-cert.pem"))
        assertTrue(SslCertInstallManager.isSafeUnixPath("/data/local/tmp/cert-der.crt"))
    }

    // -------------------------------------------------------------------------
    // 2. Dual-Format SHA-256 Probe Parsing (DER vs PEM)
    // -------------------------------------------------------------------------

    @Test
    fun parseProbe_installedPersistentAndStagedMatchedAndUserDerMatched() {
        val stdout = """
            ROOT=1
            KSU=1
            APEX_PRESENT=1
            APEX_CERT_SHA=$samplePemSha
            SYS_CERT_SHA=$samplePemSha
            KSU_CERT_SHA=$samplePemSha
            KSU_MODULE_EXISTS=1
            USER_CERT_SHA=$sampleDerSha
            DER_STAGED_SHA=$sampleDerSha
            GLOBAL_HTTP_PROXY=127.0.0.1:8888
        """.trimIndent()

        val status = SslCertInstallManager.parseSystemAndStagingProbe(
            stdout = stdout,
            expectedDerSha256Hex = sampleDerSha,
            expectedPemSha256Hex = samplePemSha,
            expectedCertFileName = sampleCertName,
        )

        assertTrue(status.rootAvailable)
        assertTrue(status.kernelSuDetected)
        assertTrue(status.apexConscryptPresent)
        assertEquals(CertStoreStatus.INSTALLED, status.userStoreStatus)
        assertEquals(CertStoreStatus.INSTALLED_PERSISTENT, status.systemStoreStatus)
        assertTrue(status.systemPersistentModuleInstalled)
        assertEquals(StagingStatus.STAGED_MATCHED, status.derStagingStatus)
        assertEquals("127.0.0.1:8888", status.activeGlobalHttpProxy)
    }

    @Test
    fun parseProbe_userStoreAcceptsEitherDerOrPemHash_whileSystemRequiresPemAndDerStagingRequiresDer() {
        // User store with PEM hash -> INSTALLED
        val userPemStdout = """
            ROOT=1
            KSU=1
            APEX_PRESENT=1
            APEX_CERT_SHA=$samplePemSha
            SYS_CERT_SHA=$samplePemSha
            KSU_CERT_SHA=MISSING
            KSU_MODULE_EXISTS=0
            USER_CERT_SHA=$samplePemSha
            DER_STAGED_SHA=$sampleDerSha
            GLOBAL_HTTP_PROXY=null
        """.trimIndent()

        val userPemStatus = SslCertInstallManager.parseSystemAndStagingProbe(
            stdout = userPemStdout,
            expectedDerSha256Hex = sampleDerSha,
            expectedPemSha256Hex = samplePemSha,
            expectedCertFileName = sampleCertName,
        )

        assertEquals(CertStoreStatus.INSTALLED, userPemStatus.userStoreStatus)
        assertEquals(CertStoreStatus.INSTALLED, userPemStatus.systemStoreStatus)
        assertFalse(userPemStatus.systemPersistentModuleInstalled)
        assertEquals(StagingStatus.STAGED_MATCHED, userPemStatus.derStagingStatus)
        assertNull(userPemStatus.activeGlobalHttpProxy)

        // Swapped formats: DER hash in system store and PEM hash in DER staging -> BOTH STALE!
        val swappedStdout = """
            ROOT=1
            KSU=1
            APEX_PRESENT=1
            APEX_CERT_SHA=$sampleDerSha
            SYS_CERT_SHA=$sampleDerSha
            KSU_CERT_SHA=$sampleDerSha
            KSU_MODULE_EXISTS=1
            USER_CERT_SHA=$otherSha
            DER_STAGED_SHA=$samplePemSha
            GLOBAL_HTTP_PROXY=:0
        """.trimIndent()

        val swappedStatus = SslCertInstallManager.parseSystemAndStagingProbe(
            stdout = swappedStdout,
            expectedDerSha256Hex = sampleDerSha,
            expectedPemSha256Hex = samplePemSha,
            expectedCertFileName = sampleCertName,
        )

        assertEquals(CertStoreStatus.STALE, swappedStatus.systemStoreStatus)
        assertFalse(swappedStatus.systemPersistentModuleInstalled)
        assertEquals(StagingStatus.STALE, swappedStatus.derStagingStatus)
        assertEquals(CertStoreStatus.STALE, swappedStatus.userStoreStatus)
        assertNull(swappedStatus.activeGlobalHttpProxy)
    }

    @Test
    fun parseProbe_notInstalledAndNotStaged() {
        val stdout = """
            ROOT=1
            KSU=0
            APEX_PRESENT=1
            APEX_CERT_SHA=MISSING
            SYS_CERT_SHA=MISSING
            KSU_CERT_SHA=MISSING
            KSU_MODULE_EXISTS=0
            USER_CERT_SHA=MISSING
            DER_STAGED_SHA=MISSING
            GLOBAL_HTTP_PROXY=
        """.trimIndent()

        val status = SslCertInstallManager.parseSystemAndStagingProbe(
            stdout = stdout,
            expectedDerSha256Hex = sampleDerSha,
            expectedPemSha256Hex = samplePemSha,
            expectedCertFileName = sampleCertName,
        )

        assertTrue(status.rootAvailable)
        assertFalse(status.kernelSuDetected)
        assertTrue(status.apexConscryptPresent)
        assertEquals(CertStoreStatus.NOT_INSTALLED, status.userStoreStatus)
        assertEquals(CertStoreStatus.NOT_INSTALLED, status.systemStoreStatus)
        assertFalse(status.systemPersistentModuleInstalled)
        assertEquals(StagingStatus.NOT_STAGED, status.derStagingStatus)
        assertNull(status.activeGlobalHttpProxy)
    }

    @Test
    fun parseProbe_systemOnlyWithoutApexBindMount_isStaleWhenApexPresent() {
        val stdout = """
            ROOT=1
            KSU=1
            APEX_PRESENT=1
            APEX_CERT_SHA=MISSING
            SYS_CERT_SHA=$samplePemSha
            KSU_CERT_SHA=MISSING
            KSU_MODULE_EXISTS=0
            USER_CERT_SHA=MISSING
            DER_STAGED_SHA=MISSING
        """.trimIndent()

        val status = SslCertInstallManager.parseSystemAndStagingProbe(
            stdout = stdout,
            expectedDerSha256Hex = sampleDerSha,
            expectedPemSha256Hex = samplePemSha,
            expectedCertFileName = sampleCertName,
        )

        assertEquals(CertStoreStatus.STALE, status.systemStoreStatus)
        assertTrue(status.systemStoreDetail.contains("APEX", ignoreCase = true) || status.systemStoreDetail.contains("bind-mounted"))
    }

    @Test
    fun parseProbe_legacyDeviceWithoutApex_matchesSystemCacerts() {
        val stdout = """
            ROOT=1
            KSU=0
            APEX_PRESENT=0
            APEX_CERT_SHA=MISSING
            SYS_CERT_SHA=$samplePemSha
            KSU_CERT_SHA=MISSING
            KSU_MODULE_EXISTS=0
            USER_CERT_SHA=MISSING
            DER_STAGED_SHA=MISSING
        """.trimIndent()

        val status = SslCertInstallManager.parseSystemAndStagingProbe(
            stdout = stdout,
            expectedDerSha256Hex = sampleDerSha,
            expectedPemSha256Hex = samplePemSha,
            expectedCertFileName = sampleCertName,
        )

        assertFalse(status.apexConscryptPresent)
        assertEquals(CertStoreStatus.INSTALLED, status.systemStoreStatus)
    }

    @Test
    fun parseProbe_rootDenied_andProbeEnvironmentPreservesAndroidCaStoreUserCheck() {
        val deniedStatus = SslCertInstallManager.parseSystemAndStagingProbe(
            stdout = "ROOT=0\n",
            expectedDerSha256Hex = sampleDerSha,
            expectedPemSha256Hex = samplePemSha,
            expectedCertFileName = sampleCertName,
        )

        assertFalse(deniedStatus.rootAvailable)
        assertEquals(CertStoreStatus.ROOT_DENIED, deniedStatus.systemStoreStatus)
        assertEquals(StagingStatus.ERROR, deniedStatus.derStagingStatus)

        // When su fails, probeEnvironment still surfaces AndroidCAStore user cert detection
        val failingShell = FakeRootShellRunner { _, _ ->
            ShellCommandResult(exitCode = 1, stdout = "", stderr = "su: permission denied")
        }
        val ca = LocalCaGenerator.generateCa()
        val caInfo = LocalCaGenerator.inspectCertificate(ca.certificate, ca.certificateDer, ca.certificatePem)
        val manager = SslCertInstallManager(
            rootShell = failingShell,
            androidUserStoreInspector = {
                AndroidUserStoreCheck(
                    status = CertStoreStatus.INSTALLED,
                    detail = "Installed in AndroidCAStore (user:${caInfo.subjectHashOld}.0)",
                )
            },
        )

        val env = manager.probeEnvironment(caInfo)
        assertFalse(env.rootAvailable)
        assertEquals(CertStoreStatus.ROOT_DENIED, env.systemStoreStatus)
        assertEquals(CertStoreStatus.INSTALLED, env.userStoreStatus)
        assertTrue(env.userStoreDetail.contains("AndroidCAStore"))
        assertEquals(1, failingShell.commands.size)
        assertTrue(failingShell.commands.single().contains("nsenter --mount=/proc/1/ns/mnt"))
    }

    // -------------------------------------------------------------------------
    // 3. System Install Command (Android 17 APEX Conscrypt + PID 1 + KernelSU)
    // -------------------------------------------------------------------------

    @Test
    fun buildSystemInstallCommand_withKernelSuPersistence_containsAllAndroid17AndSecurityInvariants() {
        val stagedPem = "/data/user/0/com.fridascope.app/files/ssl/ca-cert.pem"
        val cmd = SslCertInstallManager.buildSystemInstallCommand(
            stagedPemPath = stagedPem,
            certFileName = sampleCertName,
            persistKernelSuModule = true,
        )

        // PID 1 mount namespace execution
        assertTrue(cmd.contains("nsenter --mount=/proc/1/ns/mnt -- sh -c"), "Must run in PID 1 mount namespace")

        // tmpfs with explicit permissions & ownership
        assertTrue(cmd.contains("mount -t tmpfs -o mode=755,uid=0,gid=0 tmpfs"), "Must mount tmpfs with mode=755,uid=0,gid=0")
        assertTrue(cmd.contains("chown 0:0 /system/etc/security/cacerts /system/etc/security/cacerts/*"))
        assertTrue(cmd.contains("chmod 755 /system/etc/security/cacerts"))
        assertTrue(cmd.contains("chmod 644 /system/etc/security/cacerts/*"))

        // SELinux labeling with fallback
        assertTrue(
            cmd.contains("chcon u:object_r:system_security_cacerts_file:s0 /system/etc/security/cacerts /system/etc/security/cacerts/*"),
            "Must apply system_security_cacerts_file SELinux context",
        )
        assertTrue(
            cmd.contains("chcon u:object_r:system_file:s0 /system/etc/security/cacerts /system/etc/security/cacerts/*"),
            "Must include system_file SELinux fallback context",
        )

        // APEX Conscrypt bind mount + zygote/zygote64/webview_zygote propagation
        assertTrue(cmd.contains("mount --bind /system/etc/security/cacerts /apex/com.android.conscrypt/cacerts"))
        assertTrue(cmd.contains("zygote"))
        assertTrue(cmd.contains("zygote64"))
        assertTrue(cmd.contains("webview_zygote"))
        assertTrue(
            cmd.contains("pidof \"\$ZNAME\" 2>/dev/null || true"),
            "Must guard pidof with || true under set -e for 64-bit-only Android 17 devices",
        )

        // KernelSU persistent module using service.sh (NOT post-fs-data.sh)
        assertTrue(cmd.contains("/data/adb/modules/fridascope-ca/system/etc/security/cacerts/$sampleCertName"))
        assertTrue(cmd.contains("/data/adb/modules/fridascope-ca/module.prop"))
        assertTrue(cmd.contains("/data/adb/modules/fridascope-ca/service.sh"))
        assertFalse(cmd.contains("post-fs-data.sh"), "Must NEVER use post-fs-data.sh for APEX Conscrypt")
    }

    @Test
    fun buildSystemInstallCommand_withoutKernelSuPersistence_omitsModuleWrite() {
        val cmd = SslCertInstallManager.buildSystemInstallCommand(
            stagedPemPath = "/data/user/0/com.fridascope.app/files/ssl/ca-cert.pem",
            certFileName = sampleCertName,
            persistKernelSuModule = false,
        )

        assertTrue(cmd.contains("nsenter --mount=/proc/1/ns/mnt"))
        assertTrue(cmd.contains("/apex/com.android.conscrypt/cacerts"))
        assertFalse(cmd.contains("/data/adb/modules/fridascope-ca"))
        assertFalse(cmd.contains("service.sh"))
    }

    // -------------------------------------------------------------------------
    // 4. System Remove Command & Execution
    // -------------------------------------------------------------------------

    @Test
    fun buildSystemRemoveCommand_cleansPid1NamespaceAndKsuCurrentAndLegacyPaths() {
        val cmd = SslCertInstallManager.buildSystemRemoveCommand(sampleCertName)

        assertTrue(cmd.contains("nsenter --mount=/proc/1/ns/mnt -- sh -c"))
        assertTrue(cmd.contains("/apex/com.android.conscrypt/cacerts/$sampleCertName"))
        assertTrue(cmd.contains("/system/etc/security/cacerts/$sampleCertName"))
        assertTrue(cmd.contains("/data/local/tmp/fridascope-cacerts/$sampleCertName"))
        assertTrue(cmd.contains("/data/adb/modules/fridascope-ca/system/etc/security/cacerts/$sampleCertName"))
        assertTrue(cmd.contains("/data/adb/modules/fridascope-ca/cacerts/$sampleCertName"))
        assertTrue(cmd.contains("rm -rf '/data/adb/modules/fridascope-ca'"))
        assertTrue(cmd.contains("umount -l"), "Must lazily unmount tmpfs overlays to restore stock read-only stores")
        assertTrue(cmd.contains("zygote64"))
        assertTrue(cmd.contains("webview_zygote"))

        val shell = FakeRootShellRunner()
        val manager = SslCertInstallManager(rootShell = shell)
        val result = manager.removeFromSystemStore(sampleCertName)
        assertTrue(result.isSuccess)
        assertEquals(1, shell.commands.size)
        assertEquals(cmd, shell.commands.single())
    }

    @Test
    fun restoreManifestAndProxyRestoreAndProbeOverlayFlags() {
        val tempDir = Files.createTempDirectory("fridascope-restore-state-test").toFile()
        try {
            val stateStore = SslRestoreStateStore(tempDir)
            assertTrue(stateStore.load().installedSystemCerts.isEmpty())

            stateStore.recordUserCertInstalled("11111111.0")
            stateStore.recordSystemCertInstalled("22222222.0", mountedTmpfsByApp = true)
            stateStore.setStagedDerByApp(true)
            stateStore.recordPreviousGlobalProxyIfUnset("10.0.0.5:8080")
            // Recording again must NOT overwrite the original saved proxy
            stateStore.recordPreviousGlobalProxyIfUnset("127.0.0.1:8888")

            val reloaded = SslRestoreStateStore(tempDir).load()
            assertEquals(setOf("11111111.0"), reloaded.installedUserCerts)
            assertEquals(setOf("22222222.0"), reloaded.installedSystemCerts)
            assertTrue(reloaded.stagedDerByApp)
            assertTrue(reloaded.systemTmpfsMountedByApp)
            assertTrue(reloaded.hasRecordedPreviousProxy)
            assertEquals("10.0.0.5:8080", reloaded.previousGlobalHttpProxy)

            // Probe parses tmpfs mount flags & KSU cert list cleanly
            val probeStdout = """
                ROOT=1
                KSU=1
                APEX_PRESENT=1
                SYS_TMPFS=1
                APEX_TMPFS=1
                KSU_MODULE_PRESENT=1
                KSU_CERT_FILES=22222222.0,33333333.0
                APEX_CERT_SHA=$samplePemSha
                SYS_CERT_SHA=$samplePemSha
                KSU_CERT_SHA=$samplePemSha
                KSU_MODULE_EXISTS=1
                USER_CERT_SHA=MISSING
                DER_STAGED_SHA=MISSING
            """.trimIndent()
            val status = SslCertInstallManager.parseSystemAndStagingProbe(
                stdout = probeStdout,
                expectedDerSha256Hex = sampleDerSha,
                expectedPemSha256Hex = samplePemSha,
                expectedCertFileName = "22222222.0",
            )
            assertTrue(status.isSystemOverlayActive)
            assertTrue(status.isDeviceModified)
            assertTrue(status.ksuModulePresent)
            assertEquals(listOf("22222222.0", "33333333.0"), status.detectedKsuCertFiles)

            // Proxy restore restores exact original value, or clears when original was null
            val shell = FakeRootShellRunner()
            val proxyCtrl = AndroidProxySettingsController(rootShell = shell)
            assertTrue(proxyCtrl.restoreGlobalProxy("10.0.0.5:8080").isSuccess)
            assertEquals("settings put global http_proxy '10.0.0.5:8080'", shell.commands.last())
            assertTrue(proxyCtrl.restoreGlobalProxy(null).isSuccess)
            assertEquals("settings put global http_proxy :0 && settings delete global http_proxy", shell.commands.last())
            assertTrue(proxyCtrl.restoreGlobalProxy("bad; id").isFailure)

            // Clearing tracked state resets cleanly
            stateStore.clearUserCerts(listOf("11111111.0"))
            stateStore.clearSystemCerts(listOf("22222222.0"), unmountedOverlay = true)
            stateStore.setStagedDerByApp(false)
            stateStore.clearPreviousGlobalProxy()
            val cleared = stateStore.load()
            assertTrue(cleared.installedUserCerts.isEmpty())
            assertTrue(cleared.installedSystemCerts.isEmpty())
            assertFalse(cleared.stagedDerByApp)
            assertFalse(cleared.systemTmpfsMountedByApp)
            assertFalse(cleared.hasRecordedPreviousProxy)
            assertNull(cleared.previousGlobalHttpProxy)
        } finally {
            tempDir.deleteRecursively()
        }
    }

    // -------------------------------------------------------------------------
    // 5. User Store Spec & Removal
    // -------------------------------------------------------------------------

    @Test
    fun userStore_intentSpecAndRootRemoval() {
        val ca = LocalCaGenerator.generateCa()
        val spec = SslCertInstallManager.buildUserInstallIntentSpec(ca, "FridaScope Test CA")

        assertEquals("FridaScope Test CA", spec.displayName)
        assertContentEquals(ca.certificateDer, spec.certificateDer)

        val shell = FakeRootShellRunner()
        val manager = SslCertInstallManager(rootShell = shell)
        val removeResult = manager.removeFromUserStoreRoot(sampleCertName)
        assertTrue(removeResult.isSuccess)
        assertEquals("rm -f '/data/misc/user/0/cacerts-added/$sampleCertName'", shell.commands.single())
    }

    // -------------------------------------------------------------------------
    // 6. DER Staging (/data/local/tmp/cert-der.crt), Verification & Removal
    // -------------------------------------------------------------------------

    @Test
    fun derStaging_stagesVerifiesSha256AndRemoves() {
        val tempDir = Files.createTempDirectory("fridascope-m4-test").toFile()
        try {
            val store = LocalCaStore(tempDir)
            val ca = store.createOrReplace()
            val expectedDerSha = ca.derSha256Hex

            // 1) Verified via sha256sum
            val okShell = FakeRootShellRunner { _, _ ->
                ShellCommandResult(
                    exitCode = 0,
                    stdout = "$expectedDerSha  /data/local/tmp/cert-der.crt\n",
                    stderr = "",
                )
            }
            val manager = SslCertInstallManager(rootShell = okShell)
            val stageOk = manager.stageDerCertificate(store.certDerFile, expectedDerSha)
            assertTrue(stageOk.isSuccess, "Expected DER staging success: ${stageOk.exceptionOrNull()}")
            val stagedCmd = okShell.commands.single()
            assertTrue(stagedCmd.contains("/data/local/tmp/cert-der.crt"))
            assertTrue(stagedCmd.contains("chmod 644 '/data/local/tmp/cert-der.crt'"))
            assertTrue(stagedCmd.contains("sha256sum '/data/local/tmp/cert-der.crt'"))

            // 2) Verified via byte-size fallback when sha256sum is absent
            val wcShell = FakeRootShellRunner { _, _ ->
                ShellCommandResult(
                    exitCode = 0,
                    stdout = "${ca.certificateDer.size}\n",
                    stderr = "",
                )
            }
            val wcManager = SslCertInstallManager(rootShell = wcShell)
            assertTrue(wcManager.stageDerCertificate(store.certDerFile, expectedDerSha).isSuccess)

            // 3) Fails when device reports mismatched sha256sum
            val mismatchShell = FakeRootShellRunner { _, _ ->
                ShellCommandResult(
                    exitCode = 0,
                    stdout = "$otherSha  /data/local/tmp/cert-der.crt\n",
                    stderr = "",
                )
            }
            val mismatchRes = SslCertInstallManager(rootShell = mismatchShell)
                .stageDerCertificate(store.certDerFile, expectedDerSha)
            assertTrue(mismatchRes.isFailure)

            // 4) Fails before invoking shell when local file SHA does not match expected DER SHA
            val unusedShell = FakeRootShellRunner()
            val localMismatch = SslCertInstallManager(rootShell = unusedShell)
                .stageDerCertificate(store.certDerFile, otherSha)
            assertTrue(localMismatch.isFailure)
            assertTrue(unusedShell.commands.isEmpty())

            // 5) Fails before invoking shell when file is missing
            val missingRes = SslCertInstallManager(rootShell = unusedShell)
                .stageDerCertificate(File(tempDir, "missing.der"), expectedDerSha)
            assertTrue(missingRes.isFailure)
            assertTrue(unusedShell.commands.isEmpty())

            // 6) Removal command
            val rmShell = FakeRootShellRunner()
            val rmRes = SslCertInstallManager(rootShell = rmShell).removeStagedDerCertificate()
            assertTrue(rmRes.isSuccess)
            assertEquals("rm -f '/data/local/tmp/cert-der.crt'", rmShell.commands.single())

            // 7) System store install end-to-end with real PEM file
            val sysShell = FakeRootShellRunner()
            val caInfo = LocalCaGenerator.inspectCertificate(ca.certificate, ca.certificateDer, ca.certificatePem)
            val sysRes = SslCertInstallManager(rootShell = sysShell)
                .installToSystemStore(store.certPemFile, caInfo.androidCertFileName, persistKernelSuModule = true)
            assertTrue(sysRes.isSuccess, "Expected system store install success: ${sysRes.exceptionOrNull()}")
            assertTrue(sysShell.commands.single().contains("nsenter --mount=/proc/1/ns/mnt"))
            assertTrue(sysShell.commands.single().contains(caInfo.androidCertFileName))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    // -------------------------------------------------------------------------
    // 7. AndroidProxySettingsController
    // -------------------------------------------------------------------------

    @Test
    fun proxySettingsController_applyReadClearAndRejectInvalidPorts() {
        val shell = FakeRootShellRunner { cmd, _ ->
            when {
                cmd.startsWith("settings put global http_proxy 127.0.0.1:") ->
                    ShellCommandResult(exitCode = 0, stdout = "", stderr = "")
                cmd == "settings get global http_proxy" ->
                    ShellCommandResult(exitCode = 0, stdout = "127.0.0.1:8888\n", stderr = "")
                cmd == "settings put global http_proxy :0 && settings delete global http_proxy" ->
                    ShellCommandResult(exitCode = 0, stdout = "", stderr = "")
                else ->
                    ShellCommandResult(exitCode = 1, stdout = "", stderr = "unexpected: $cmd")
            }
        }
        val controller = AndroidProxySettingsController(rootShell = shell)

        // Invalid ports rejected without invoking root shell
        for (badPort in listOf(0, -1, 65536, 100_000)) {
            val res = controller.applyGlobalProxy(badPort)
            assertTrue(res.isFailure, "Port $badPort should fail")
            assertTrue(res.exceptionOrNull() is IllegalArgumentException)
        }
        assertTrue(shell.commands.isEmpty())

        // Apply valid port
        val applyRes = controller.applyGlobalProxy(8888)
        assertTrue(applyRes.isSuccess)
        assertEquals("127.0.0.1:8888", applyRes.getOrNull())
        assertEquals("settings put global http_proxy 127.0.0.1:8888", shell.commands.last())

        // Read active proxy
        assertEquals("127.0.0.1:8888", controller.readGlobalProxy())

        // Clear global proxy
        val clearRes = controller.clearGlobalProxy()
        assertTrue(clearRes.isSuccess)
        assertEquals("settings put global http_proxy :0 && settings delete global http_proxy", shell.commands.last())

        // Normalization of empty / sentinel values
        for (sentinel in listOf(null, "", "   \n", "null", "NULL\n", ":0", ":0\n", "none")) {
            assertNull(
                AndroidProxySettingsController.normalizeGlobalProxyValue(sentinel),
                "Expected null for sentinel: $sentinel",
            )
        }
        assertEquals(
            "127.0.0.1:8080",
            AndroidProxySettingsController.normalizeGlobalProxyValue("  127.0.0.1:8080 \n"),
        )

        // Timeout / failure propagation
        val timeoutShell = FakeRootShellRunner { _, _ ->
            ShellCommandResult(exitCode = -1, stdout = "", stderr = "timeout", timedOut = true)
        }
        val timeoutController = AndroidProxySettingsController(rootShell = timeoutShell)
        assertTrue(timeoutController.applyGlobalProxy(8888).isFailure)
        assertTrue(timeoutController.clearGlobalProxy().isFailure)
        assertNull(timeoutController.readGlobalProxy())
        assertNotNull(timeoutController.applyGlobalProxy(8888).exceptionOrNull())
    }
}
