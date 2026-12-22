package com.fridascope.app.ssl

import android.content.Intent
import android.security.KeyChain
import com.fridascope.engine.ssl.CaCertificateInfo
import com.fridascope.engine.ssl.LocalCaGenerator
import com.fridascope.engine.ssl.LocalCaMaterial
import com.fridascope.engine.text.TextBounds
import java.io.File
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.Base64
import java.util.Locale

enum class CertStoreStatus {
    INSTALLED,
    INSTALLED_PERSISTENT,
    STALE,
    NOT_INSTALLED,
    ROOT_DENIED,
    UNAVAILABLE,
}

enum class StagingStatus {
    STAGED_MATCHED,
    STALE,
    NOT_STAGED,
    ERROR,
}

data class SslEnvironmentStatus(
    val rootAvailable: Boolean,
    val kernelSuDetected: Boolean,
    val apexConscryptPresent: Boolean,
    val userStoreStatus: CertStoreStatus,
    val userStoreDetail: String,
    val systemStoreStatus: CertStoreStatus,
    val systemStoreDetail: String,
    val systemPersistentModuleInstalled: Boolean,
    val derStagingStatus: StagingStatus,
    val derStagingDetail: String,
    val activeGlobalHttpProxy: String? = null,
    val systemTmpfsMounted: Boolean = false,
    val apexTmpfsMounted: Boolean = false,
    val ksuModulePresent: Boolean = false,
    val detectedKsuCertFiles: List<String> = emptyList(),
) {
    val isSystemOverlayActive: Boolean
        get() = systemTmpfsMounted || apexTmpfsMounted

    val isDeviceModified: Boolean
        get() = isSystemOverlayActive ||
            ksuModulePresent ||
            systemPersistentModuleInstalled ||
            userStoreStatus == CertStoreStatus.INSTALLED ||
            userStoreStatus == CertStoreStatus.STALE ||
            systemStoreStatus == CertStoreStatus.INSTALLED ||
            systemStoreStatus == CertStoreStatus.INSTALLED_PERSISTENT ||
            systemStoreStatus == CertStoreStatus.STALE ||
            derStagingStatus == StagingStatus.STAGED_MATCHED ||
            derStagingStatus == StagingStatus.STALE
}

data class UserInstallIntentSpec(
    val displayName: String,
    val certificateDer: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is UserInstallIntentSpec) return false
        return displayName == other.displayName && certificateDer.contentEquals(other.certificateDer)
    }

    override fun hashCode(): Int = 31 * displayName.hashCode() + certificateDer.contentHashCode()
}

data class AndroidUserStoreCheck(
    val status: CertStoreStatus,
    val detail: String,
)

/**
 * Manages installation, status probing, and removal of FridaScope's managed local CA across:
 * 1. Android User Certificate Store (`KeyChain`, `AndroidCAStore`, `/data/misc/user/0/cacerts-added`).
 * 2. Rooted Android 17 (API 37, KernelSU) System / APEX Conscrypt CA store
 *    (`/apex/com.android.conscrypt/cacerts` + `/system/etc/security/cacerts`) via PID 1 mount
 *    namespace `tmpfs` + SELinux labeling + `zygote`/`zygote64`/`webview_zygote` propagation,
 *    with optional KernelSU `service.sh` boot persistence.
 * 3. External script DER staging at `/data/local/tmp/cert-der.crt`.
 */
class SslCertInstallManager(
    private val rootShell: RootShellRunner = SuRootShellRunner(),
    private val commandTimeoutMs: Long = DEFAULT_TIMEOUT_MS,
    private val androidUserStoreInspector: (CaCertificateInfo?) -> AndroidUserStoreCheck? =
        Companion::inspectAndroidCaStoreUserCerts,
) {

    fun createUserInstallIntent(
        ca: LocalCaMaterial,
        displayName: String = DEFAULT_DISPLAY_NAME,
    ): Intent = Companion.createUserInstallIntent(ca, displayName)

    fun buildUserInstallIntentSpec(
        ca: LocalCaMaterial,
        displayName: String = DEFAULT_DISPLAY_NAME,
    ): UserInstallIntentSpec = Companion.buildUserInstallIntentSpec(ca, displayName)

    fun buildSystemInstallCommand(
        stagedPemPath: String,
        certFileName: String,
        persistKernelSuModule: Boolean,
    ): String = Companion.buildSystemInstallCommand(stagedPemPath, certFileName, persistKernelSuModule)

    fun buildSystemRemoveCommand(certFileName: String): String =
        Companion.buildSystemRemoveCommand(certFileName)

    fun buildSystemRestoreCommand(
        certFileNames: Collection<String>,
        unmountOverlay: Boolean = true,
    ): String = Companion.buildSystemRestoreCommand(certFileNames, unmountOverlay)

    fun removeAndRestoreSystemStore(
        certFileNames: Collection<String>,
        unmountOverlay: Boolean = true,
    ): Result<String> {
        val validated = runCatching {
            certFileNames.map { requireValidCertFileName(it) }.distinct()
        }.getOrElse { return Result.failure(it) }
        val cmd = buildSystemRestoreCommand(validated, unmountOverlay = unmountOverlay)
        val result = rootShell.run(cmd, INSTALL_TIMEOUT_MS)
        val label = if (validated.isEmpty()) "system/APEX overlay" else validated.joinToString(", ")
        return checkShellResult(
            result = result,
            actionDescription = "restore system/APEX CA store ($label)",
            successMessage = if (unmountOverlay) {
                "Restored system/APEX Conscrypt store to stock read-only state and removed KernelSU module"
            } else {
                "Removed $label from system/APEX Conscrypt store"
            },
        )
    }

    fun removeMultipleFromUserStoreRoot(certFileNames: Collection<String>): Result<String> {
        val validated = runCatching {
            certFileNames.map { requireValidCertFileName(it) }.distinct()
        }.getOrElse { return Result.failure(it) }
        if (validated.isEmpty()) {
            return Result.success("No tracked user CA certificates to remove")
        }
        val targets = validated.joinToString(" ") { "'$USER_CACERTS_ADDED_DIR/$it'" }
        val result = rootShell.run("rm -f $targets", commandTimeoutMs)
        return checkShellResult(
            result = result,
            actionDescription = "remove user CA(s) ${validated.joinToString(", ")}",
            successMessage = "Removed ${validated.joinToString(", ")} from Android user store",
        )
    }

    fun removeStagedArtifacts(): Result<String> {
        val result = rootShell.run(
            "rm -f '$STAGED_DER_PATH' '$TEMP_STAGE_PEM_PATH' && rm -rf '$STAGING_TMP_DIR'",
            commandTimeoutMs,
        )
        return checkShellResult(
            result = result,
            actionDescription = "remove staged SSL artifacts",
            successMessage = "Removed $STAGED_DER_PATH and temporary staging files",
        )
    }

    fun buildEnvironmentProbeCommand(certFileName: String?): String =
        Companion.buildEnvironmentProbeCommand(certFileName)

    fun parseSystemAndStagingProbe(
        stdout: String,
        expectedDerSha256Hex: String?,
        expectedPemSha256Hex: String?,
        expectedCertFileName: String?,
    ): SslEnvironmentStatus = Companion.parseSystemAndStagingProbe(
        stdout = stdout,
        expectedDerSha256Hex = expectedDerSha256Hex,
        expectedPemSha256Hex = expectedPemSha256Hex,
        expectedCertFileName = expectedCertFileName,
    )

    fun probeEnvironment(caInfo: CaCertificateInfo?): SslEnvironmentStatus {
        val certFileName = caInfo?.androidCertFileName?.also {
            if (!isValidCertFileName(it)) {
                throw IllegalArgumentException("Invalid Android cert filename: $it")
            }
        }
        val androidUserCheck = runCatching { androidUserStoreInspector(caInfo) }.getOrNull()

        val probeCmd = buildEnvironmentProbeCommand(certFileName)
        val result = rootShell.run(probeCmd, commandTimeoutMs)
        val parsed = if (result.timedOut || result.exitCode != 0) {
            val reason = when {
                result.timedOut -> "Root probe timed out after ${commandTimeoutMs / 1000}s"
                result.stderr.isNotBlank() -> TextBounds.truncate(result.stderr.trim(), 160)
                result.stdout.isNotBlank() -> TextBounds.truncate(result.stdout.trim(), 160)
                else -> "su exited with code ${result.exitCode}"
            }
            SslEnvironmentStatus(
                rootAvailable = false,
                kernelSuDetected = false,
                apexConscryptPresent = false,
                userStoreStatus = CertStoreStatus.UNAVAILABLE,
                userStoreDetail = "Unable to inspect user store via root ($reason)",
                systemStoreStatus = CertStoreStatus.ROOT_DENIED,
                systemStoreDetail = "Root access denied ($reason). Grant root in KernelSU / Magisk.",
                systemPersistentModuleInstalled = false,
                derStagingStatus = StagingStatus.ERROR,
                derStagingDetail = "Root access required to inspect $STAGED_DER_PATH ($reason)",
                activeGlobalHttpProxy = null,
            )
        } else {
            parseSystemAndStagingProbe(
                stdout = result.stdout,
                expectedDerSha256Hex = caInfo?.derSha256Hex,
                expectedPemSha256Hex = caInfo?.pemSha256Hex,
                expectedCertFileName = certFileName,
            )
        }

        return mergeAndroidUserStoreCheck(parsed, androidUserCheck)
    }

    fun removeFromUserStoreRoot(certFileName: String): Result<String> {
        val validated = runCatching { requireValidCertFileName(certFileName) }
            .getOrElse { return Result.failure(it) }
        val targetPath = "$USER_CACERTS_ADDED_DIR/$validated"
        val result = rootShell.run("rm -f '$targetPath'", commandTimeoutMs)
        return checkShellResult(
            result = result,
            actionDescription = "remove user CA $targetPath",
            successMessage = "Removed $targetPath from Android user store",
        )
    }

    fun installToSystemStore(
        sourcePemFile: File,
        certFileName: String,
        persistKernelSuModule: Boolean = true,
    ): Result<String> {
        val validatedName = runCatching { requireValidCertFileName(certFileName) }
            .getOrElse { return Result.failure(it) }
        if (!sourcePemFile.isFile) {
            return Result.failure(
                IllegalArgumentException("Source PEM file does not exist: ${sourcePemFile.path}"),
            )
        }
        val pemBytes = runCatching { sourcePemFile.readBytes() }
            .getOrElse { return Result.failure(it) }
        if (pemBytes.isEmpty()) {
            return Result.failure(IllegalArgumentException("Source PEM file is empty"))
        }

        val absPath = sourcePemFile.absolutePath
        if (isSafeUnixPath(absPath)) {
            val installCmd = buildSystemInstallCommand(
                stagedPemPath = absPath,
                certFileName = validatedName,
                persistKernelSuModule = persistKernelSuModule,
            )
            val result = rootShell.run(installCmd, INSTALL_TIMEOUT_MS)
            return checkShellResult(
                result = result,
                actionDescription = "install system CA $validatedName",
                successMessage = if (persistKernelSuModule) {
                    "Installed $validatedName to system/APEX Conscrypt store and KernelSU module"
                } else {
                    "Installed $validatedName live to system/APEX Conscrypt store"
                },
            )
        }

        val b64 = Base64.getEncoder().encodeToString(pemBytes)
        val installCmd = buildSystemInstallCommand(
            stagedPemPath = TEMP_STAGE_PEM_PATH,
            certFileName = validatedName,
            persistKernelSuModule = persistKernelSuModule,
        )
        val fullCmd = buildString {
            append("printf '%s' '").append(b64).append("' | base64 -d > '").append(TEMP_STAGE_PEM_PATH).append("' && ")
            append("chmod 644 '").append(TEMP_STAGE_PEM_PATH).append("' && ")
            append("( ").append(installCmd).append(" ); ")
            append("RC=\$?; rm -f '").append(TEMP_STAGE_PEM_PATH).append("'; exit \$RC")
        }
        val result = rootShell.run(fullCmd, INSTALL_TIMEOUT_MS)
        return checkShellResult(
            result = result,
            actionDescription = "install system CA $validatedName",
            successMessage = if (persistKernelSuModule) {
                "Installed $validatedName to system/APEX Conscrypt store and KernelSU module"
            } else {
                "Installed $validatedName live to system/APEX Conscrypt store"
            },
        )
    }

    fun removeFromSystemStore(certFileName: String): Result<String> {
        val validatedName = runCatching { requireValidCertFileName(certFileName) }
            .getOrElse { return Result.failure(it) }
        val removeCmd = buildSystemRemoveCommand(validatedName)
        val result = rootShell.run(removeCmd, commandTimeoutMs)
        return checkShellResult(
            result = result,
            actionDescription = "remove system CA $validatedName",
            successMessage = "Removed $validatedName from system/APEX Conscrypt store and KernelSU module",
        )
    }

    fun stageDerCertificate(
        sourceDerFile: File,
        expectedDerSha256Hex: String,
    ): Result<String> {
        val normalizedExpected = runCatching { requireValidSha256Hex(expectedDerSha256Hex) }
            .getOrElse { return Result.failure(it) }
        if (!sourceDerFile.isFile) {
            return Result.failure(
                IllegalArgumentException("Source DER file does not exist: ${sourceDerFile.path}"),
            )
        }
        val derBytes = runCatching { sourceDerFile.readBytes() }
            .getOrElse { return Result.failure(it) }
        if (derBytes.isEmpty()) {
            return Result.failure(IllegalArgumentException("Source DER file is empty"))
        }
        val localSha = LocalCaGenerator.computeSha256Hex(derBytes)
        if (!localSha.equals(normalizedExpected, ignoreCase = true)) {
            return Result.failure(
                IllegalStateException(
                    "Local DER file SHA-256 mismatch before staging (expected $normalizedExpected, got $localSha)",
                ),
            )
        }

        val absPath = sourceDerFile.absolutePath
        val cmd = if (isSafeUnixPath(absPath)) {
            buildStageDerCommand(absPath)
        } else {
            val b64 = Base64.getEncoder().encodeToString(derBytes)
            buildStageDerFromBase64Command(b64)
        }

        val result = rootShell.run(cmd, commandTimeoutMs)
        val baseCheck = checkShellResult(
            result = result,
            actionDescription = "stage DER certificate to $STAGED_DER_PATH",
            successMessage = STAGED_DER_PATH,
        )
        if (baseCheck.isFailure) return baseCheck

        val verifiedSha = extractSha256Token(result.stdout)
        if (verifiedSha != null) {
            if (!verifiedSha.equals(normalizedExpected, ignoreCase = true)) {
                return Result.failure(
                    IllegalStateException(
                        "Staged $STAGED_DER_PATH SHA-256 mismatch (expected $normalizedExpected, got $verifiedSha)",
                    ),
                )
            }
            return Result.success("Staged $STAGED_DER_PATH (SHA-256 verified)")
        }

        val byteCount = extractPositiveLongToken(result.stdout)
        if (byteCount != null && byteCount == derBytes.size.toLong()) {
            return Result.success("Staged $STAGED_DER_PATH (${derBytes.size} bytes verified)")
        }

        return Result.failure(
            IllegalStateException(
                "Could not verify staged $STAGED_DER_PATH integrity: ${TextBounds.truncate(result.stdout.trim(), 120)}",
            ),
        )
    }

    fun removeStagedDerCertificate(): Result<String> {
        val result = rootShell.run("rm -f '$STAGED_DER_PATH'", commandTimeoutMs)
        return checkShellResult(
            result = result,
            actionDescription = "remove staged DER certificate $STAGED_DER_PATH",
            successMessage = "Removed $STAGED_DER_PATH",
        )
    }

    private fun checkShellResult(
        result: com.fridascope.app.root.ShellCommandResult,
        actionDescription: String,
        successMessage: String,
    ): Result<String> {
        if (result.timedOut) {
            return Result.failure(
                IllegalStateException("Timed out trying to $actionDescription"),
            )
        }
        if (result.exitCode != 0) {
            val err = TextBounds.truncate(
                result.stderr.ifBlank { result.stdout }.ifBlank { "exit code ${result.exitCode}" },
                200,
            )
            return Result.failure(
                IllegalStateException("Failed to $actionDescription: $err"),
            )
        }
        return Result.success(successMessage)
    }

    companion object {
        const val STAGED_DER_PATH: String = "/data/local/tmp/cert-der.crt"
        const val APEX_CONSCRYPT_CACERTS: String = "/apex/com.android.conscrypt/cacerts"
        const val SYSTEM_CACERTS: String = "/system/etc/security/cacerts"
        const val USER_CACERTS_ADDED_DIR: String = "/data/misc/user/0/cacerts-added"
        const val KSU_MODULES_DIR: String = "/data/adb/modules"
        const val KSU_MODULE_DIR: String = "/data/adb/modules/fridascope-ca"
        const val KSU_MODULE_SYSTEM_CACERTS: String = "/data/adb/modules/fridascope-ca/system/etc/security/cacerts"
        const val KSU_MODULE_LEGACY_CACERTS: String = "/data/adb/modules/fridascope-ca/cacerts"
        const val STAGING_TMP_DIR: String = "/data/local/tmp/fridascope-cacerts"
        const val DEFAULT_DISPLAY_NAME: String = "FridaScope Local CA"

        private const val TEMP_STAGE_PEM_PATH: String = "/data/local/tmp/fridascope-ca-stage.pem"
        private const val DEFAULT_TIMEOUT_MS: Long = 10_000L
        private const val INSTALL_TIMEOUT_MS: Long = 20_000L

        val HASH_REGEX: Regex = Regex("^[0-9a-f]{8}$")
        val CERT_FILENAME_REGEX: Regex = Regex("^[0-9a-f]{8}\\.0$")
        val SAFE_PATH_REGEX: Regex = Regex("^/[A-Za-z0-9._/-]+$")
        val SHA256_HEX_REGEX: Regex = Regex("^[0-9a-fA-F]{64}$")

        private val SHA256_TOKEN_REGEX: Regex = Regex("""\b([0-9a-fA-F]{64})\b""")

        fun isValidCertFileName(certFileName: String): Boolean =
            CERT_FILENAME_REGEX.matches(certFileName)

        fun isSafeUnixPath(path: String): Boolean {
            if (!SAFE_PATH_REGEX.matches(path)) return false
            if (path.contains("//")) return false
            return path.split('/').none { it == ".." }
        }

        fun requireValidCertFileName(certFileName: String): String {
            require(isValidCertFileName(certFileName)) {
                "Invalid Android CA certificate filename (expected <8-hex>.0): $certFileName"
            }
            return certFileName
        }

        fun requireSafeUnixPath(path: String): String {
            require(isSafeUnixPath(path)) {
                "Unsafe UNIX path rejected: $path"
            }
            return path
        }

        fun requireValidSha256Hex(sha256Hex: String): String {
            val trimmed = sha256Hex.trim()
            require(SHA256_HEX_REGEX.matches(trimmed)) {
                "Invalid SHA-256 hex digest: $sha256Hex"
            }
            return trimmed.lowercase(Locale.US)
        }

        fun buildUserInstallIntentSpec(
            ca: LocalCaMaterial,
            displayName: String = DEFAULT_DISPLAY_NAME,
        ): UserInstallIntentSpec {
            val cleanName = displayName.trim().ifEmpty { DEFAULT_DISPLAY_NAME }
            require(ca.certificateDer.isNotEmpty()) { "CA certificate DER bytes must not be empty" }
            return UserInstallIntentSpec(
                displayName = cleanName,
                certificateDer = ca.certificateDer.copyOf(),
            )
        }

        fun createUserInstallIntent(
            ca: LocalCaMaterial,
            displayName: String = DEFAULT_DISPLAY_NAME,
        ): Intent {
            val spec = buildUserInstallIntentSpec(ca, displayName)
            return KeyChain.createInstallIntent().apply {
                putExtra(KeyChain.EXTRA_NAME, spec.displayName)
                putExtra(KeyChain.EXTRA_CERTIFICATE, spec.certificateDer)
            }
        }

        fun buildStageDerCommand(sourcePath: String): String {
            val safeSource = requireSafeUnixPath(sourcePath)
            return "cp '$safeSource' '$STAGED_DER_PATH' && " +
                "chmod 644 '$STAGED_DER_PATH' && " +
                "(sha256sum '$STAGED_DER_PATH' 2>/dev/null || wc -c < '$STAGED_DER_PATH')"
        }

        internal fun buildStageDerFromBase64Command(base64Der: String): String {
            require(base64Der.isNotEmpty() && base64Der.all { it.isLetterOrDigit() || it == '+' || it == '/' || it == '=' }) {
                "Invalid Base64 DER payload"
            }
            return "printf '%s' '$base64Der' | base64 -d > '$STAGED_DER_PATH' && " +
                "chmod 644 '$STAGED_DER_PATH' && " +
                "(sha256sum '$STAGED_DER_PATH' 2>/dev/null || wc -c < '$STAGED_DER_PATH')"
        }

        /**
         * Builds the rooted Android 17 (API 37, KernelSU) System / APEX Conscrypt CA install
         * command. Executes live `tmpfs`, SELinux labeling, and APEX bind-mount propagation
         * inside PID 1's mount namespace (`nsenter --mount=/proc/1/ns/mnt -- sh -c ...`), and
         * optionally installs a KernelSU `service.sh` late_start persistence module.
         */
        fun buildSystemInstallCommand(
            stagedPemPath: String,
            certFileName: String,
            persistKernelSuModule: Boolean,
        ): String {
            val safePemPath = requireSafeUnixPath(stagedPemPath)
            val safeCertName = requireValidCertFileName(certFileName)

            val pid1LiveScript = buildString {
                appendLine("set -e")
                appendLine("SRC_CERT='$safePemPath'")
                appendLine("CERT_NAME='$safeCertName'")
                appendLine("SYS_DIR='$SYSTEM_CACERTS'")
                appendLine("APEX_DIR='$APEX_CONSCRYPT_CACERTS'")
                appendLine("TMP_DIR='$STAGING_TMP_DIR'")
                appendLine("if [ -d \"\$APEX_DIR\" ]; then ACTIVE_SRC=\"\$APEX_DIR\"; else ACTIVE_SRC=\"\$SYS_DIR\"; fi")
                appendLine("if ! grep -q \" \$SYS_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
                appendLine("  rm -rf \"\$TMP_DIR\"")
                appendLine("  mkdir -p \"\$TMP_DIR\"")
                appendLine("  cp -f \"\$ACTIVE_SRC\"/* \"\$TMP_DIR\"/ 2>/dev/null || true")
                appendLine("  mount -t tmpfs -o mode=755,uid=0,gid=0 tmpfs \"\$SYS_DIR\"")
                appendLine("  cp -f \"\$TMP_DIR\"/* \"\$SYS_DIR\"/ 2>/dev/null || true")
                appendLine("  rm -rf \"\$TMP_DIR\"")
                appendLine("fi")
                appendLine("cp -f \"\$SRC_CERT\" \"\$SYS_DIR/\$CERT_NAME\"")
                appendLine("chown 0:0 $SYSTEM_CACERTS $SYSTEM_CACERTS/* 2>/dev/null || true")
                appendLine("chmod 755 $SYSTEM_CACERTS")
                appendLine("chmod 644 $SYSTEM_CACERTS/* 2>/dev/null || true")
                appendLine(
                    "chcon u:object_r:system_security_cacerts_file:s0 $SYSTEM_CACERTS $SYSTEM_CACERTS/* 2>/dev/null || " +
                        "chcon u:object_r:system_file:s0 $SYSTEM_CACERTS $SYSTEM_CACERTS/* 2>/dev/null || true",
                )
                appendLine("if [ -d \"\$APEX_DIR\" ]; then")
                appendLine("  if ! grep -q \" \$APEX_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
                appendLine("    mount --bind $SYSTEM_CACERTS $APEX_CONSCRYPT_CACERTS")
                appendLine("  fi")
                appendLine("  for ZNAME in zygote zygote64 webview_zygote; do")
                appendLine("    for ZPID in \$(pidof \"\$ZNAME\" 2>/dev/null || true); do")
                appendLine("      if [ -r \"/proc/\$ZPID/ns/mnt\" ] && ! grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$ZPID/mounts\" 2>/dev/null; then")
                appendLine("        nsenter --mount=\"/proc/\$ZPID/ns/mnt\" -- mount --bind $SYSTEM_CACERTS $APEX_CONSCRYPT_CACERTS 2>/dev/null || true")
                appendLine("      fi")
                appendLine("      (ps -A -o pid=,ppid= 2>/dev/null || ps -o pid,ppid 2>/dev/null) | while read -r CPID CPPID; do")
                appendLine("        if [ \"\$CPPID\" = \"\$ZPID\" ] && [ -r \"/proc/\$CPID/ns/mnt\" ]; then")
                appendLine("          if ! grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$CPID/mounts\" 2>/dev/null; then")
                appendLine("            nsenter --mount=\"/proc/\$CPID/ns/mnt\" -- mount --bind $SYSTEM_CACERTS $APEX_CONSCRYPT_CACERTS 2>/dev/null || true")
                appendLine("          fi")
                appendLine("        fi")
                appendLine("      done")
                appendLine("    done")
                appendLine("  done")
                append("fi")
            }

            val wrappedPid1 = wrapInPid1MountNamespace(pid1LiveScript)
            if (!persistKernelSuModule) {
                return wrappedPid1
            }

            val ksuPersistBlock = buildKernelSuPersistBlock(safePemPath, safeCertName)
            return "$wrappedPid1 && $ksuPersistBlock"
        }

        private fun buildKernelSuPersistBlock(safePemPath: String, safeCertName: String): String =
            buildString {
                appendLine("if [ -d '$KSU_MODULES_DIR' ]; then")
                appendLine("  mkdir -p '$KSU_MODULE_SYSTEM_CACERTS'")
                appendLine("  cp -f '$safePemPath' '$KSU_MODULE_SYSTEM_CACERTS/$safeCertName'")
                appendLine("  chmod 755 '$KSU_MODULE_DIR' '$KSU_MODULE_DIR/system' '$KSU_MODULE_DIR/system/etc' '$KSU_MODULE_DIR/system/etc/security' '$KSU_MODULE_SYSTEM_CACERTS'")
                appendLine("  chmod 644 '$KSU_MODULE_SYSTEM_CACERTS/$safeCertName'")
                appendLine("  cat <<'FRIDASCOPE_PROP' > '$KSU_MODULE_DIR/module.prop'")
                appendLine("id=fridascope-ca")
                appendLine("name=FridaScope Local CA")
                appendLine("version=1.0.0")
                appendLine("versionCode=1")
                appendLine("author=FridaScope")
                appendLine("description=Persists FridaScope local CA into Android system and APEX Conscrypt certificate stores.")
                appendLine("FRIDASCOPE_PROP")
                appendLine("  cat <<'FRIDASCOPE_SERVICE' > '$KSU_MODULE_DIR/service.sh'")
                appendLine("#!/system/bin/sh")
                appendLine("MODDIR=\${0%/*}")
                appendLine("if [ \"\$1\" != \"--in-pid1\" ] && command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then")
                appendLine("  exec nsenter --mount=/proc/1/ns/mnt -- sh \"\$0\" --in-pid1")
                appendLine("fi")
                appendLine("MOD_CERTS=\"\$MODDIR/system/etc/security/cacerts\"")
                appendLine("SYS_DIR='$SYSTEM_CACERTS'")
                appendLine("APEX_DIR='$APEX_CONSCRYPT_CACERTS'")
                appendLine("TMP_DIR='$STAGING_TMP_DIR'")
                appendLine("[ -d \"\$MOD_CERTS\" ] || exit 0")
                appendLine("WAIT_COUNT=0")
                appendLine("while [ \"\$WAIT_COUNT\" -lt 60 ]; do")
                appendLine("  if [ -d \"\$APEX_DIR\" ] && (pidof zygote64 >/dev/null 2>&1 || pidof zygote >/dev/null 2>&1); then")
                appendLine("    break")
                appendLine("  fi")
                appendLine("  WAIT_COUNT=\$((WAIT_COUNT + 1))")
                appendLine("  sleep 1")
                appendLine("done")
                appendLine("if [ -d \"\$APEX_DIR\" ]; then ACTIVE_SRC=\"\$APEX_DIR\"; else ACTIVE_SRC=\"\$SYS_DIR\"; fi")
                appendLine("if ! grep -q \" \$SYS_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
                appendLine("  rm -rf \"\$TMP_DIR\"")
                appendLine("  mkdir -p \"\$TMP_DIR\"")
                appendLine("  cp -f \"\$ACTIVE_SRC\"/* \"\$TMP_DIR\"/ 2>/dev/null || true")
                appendLine("  mount -t tmpfs -o mode=755,uid=0,gid=0 tmpfs \"\$SYS_DIR\"")
                appendLine("  cp -f \"\$TMP_DIR\"/* \"\$SYS_DIR\"/ 2>/dev/null || true")
                appendLine("  rm -rf \"\$TMP_DIR\"")
                appendLine("fi")
                appendLine("cp -f \"\$MOD_CERTS\"/*.0 \"\$SYS_DIR\"/ 2>/dev/null || true")
                appendLine("chown 0:0 $SYSTEM_CACERTS $SYSTEM_CACERTS/* 2>/dev/null || true")
                appendLine("chmod 755 $SYSTEM_CACERTS")
                appendLine("chmod 644 $SYSTEM_CACERTS/* 2>/dev/null || true")
                appendLine(
                    "chcon u:object_r:system_security_cacerts_file:s0 $SYSTEM_CACERTS $SYSTEM_CACERTS/* 2>/dev/null || " +
                        "chcon u:object_r:system_file:s0 $SYSTEM_CACERTS $SYSTEM_CACERTS/* 2>/dev/null || true",
                )
                appendLine("if [ -d \"\$APEX_DIR\" ]; then")
                appendLine("  if ! grep -q \" \$APEX_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
                appendLine("    mount --bind $SYSTEM_CACERTS $APEX_CONSCRYPT_CACERTS")
                appendLine("  fi")
                appendLine("  for ZNAME in zygote zygote64 webview_zygote; do")
                appendLine("    for ZPID in \$(pidof \"\$ZNAME\" 2>/dev/null || true); do")
                appendLine("      if [ -r \"/proc/\$ZPID/ns/mnt\" ] && ! grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$ZPID/mounts\" 2>/dev/null; then")
                appendLine("        nsenter --mount=\"/proc/\$ZPID/ns/mnt\" -- mount --bind $SYSTEM_CACERTS $APEX_CONSCRYPT_CACERTS 2>/dev/null || true")
                appendLine("      fi")
                appendLine("      (ps -A -o pid=,ppid= 2>/dev/null || ps -o pid,ppid 2>/dev/null) | while read -r CPID CPPID; do")
                appendLine("        if [ \"\$CPPID\" = \"\$ZPID\" ] && [ -r \"/proc/\$CPID/ns/mnt\" ]; then")
                appendLine("          if ! grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$CPID/mounts\" 2>/dev/null; then")
                appendLine("            nsenter --mount=\"/proc/\$CPID/ns/mnt\" -- mount --bind $SYSTEM_CACERTS $APEX_CONSCRYPT_CACERTS 2>/dev/null || true")
                appendLine("          fi")
                appendLine("        fi")
                appendLine("      done")
                appendLine("    done")
                appendLine("  done")
                appendLine("fi")
                appendLine("FRIDASCOPE_SERVICE")
                appendLine("  chmod 755 '$KSU_MODULE_DIR/service.sh'")
                append("fi")
            }

        /**
         * Builds the command removing `<hash>.0` from PID 1's APEX Conscrypt & system CA stores,
         * temporary staging directory, and KernelSU persistence module (removing the module
         * directory completely and lazily unmounting the `tmpfs` overlays when no `.0` certs remain).
         */
        fun buildSystemRemoveCommand(certFileName: String): String =
            buildSystemRestoreCommand(
                certFileNames = listOf(requireValidCertFileName(certFileName)),
                unmountOverlay = true,
            )

        /**
         * Builds the command removing one or more `<hash>.0` certs from PID 1's APEX Conscrypt
         * & system CA stores, temporary staging directory, and KernelSU persistence module.
         * When [unmountOverlay] is true and no FridaScope `.0` certs remain in the module,
         * lazily unmounts `tmpfs` overlays from `/apex/com.android.conscrypt/cacerts` and
         * `/system/etc/security/cacerts` in PID 1 plus `zygote`/`zygote64`/`webview_zygote`
         * and their children so the stock read-only OS certificate stores are immediately visible again.
         */
        fun buildSystemRestoreCommand(
            certFileNames: Collection<String>,
            unmountOverlay: Boolean = true,
        ): String {
            val safeNames = certFileNames.map { requireValidCertFileName(it) }.distinct()
            val ksuCleanup = buildString {
                for (name in safeNames) {
                    appendLine("rm -f '$KSU_MODULE_SYSTEM_CACERTS/$name' '$KSU_MODULE_LEGACY_CACERTS/$name' 2>/dev/null || true")
                }
                appendLine("HAS_CERTS=0")
                appendLine("if [ -d '$KSU_MODULE_DIR' ]; then")
                appendLine("  for f in '$KSU_MODULE_SYSTEM_CACERTS'/*.0 '$KSU_MODULE_LEGACY_CACERTS'/*.0; do")
                appendLine("    if [ -f \"\$f\" ]; then HAS_CERTS=1; break; fi")
                appendLine("  done")
                appendLine("  if [ \"\$HAS_CERTS\" = \"0\" ]; then")
                appendLine("    rm -rf '$KSU_MODULE_DIR'")
                appendLine("  fi")
                append("fi")
            }

            val pid1RemoveScript = buildString {
                val rmTargets = safeNames.flatMap { name ->
                    listOf(
                        "'$APEX_CONSCRYPT_CACERTS/$name'",
                        "'$SYSTEM_CACERTS/$name'",
                        "'$STAGING_TMP_DIR/$name'",
                    )
                }
                if (rmTargets.isNotEmpty()) {
                    appendLine("rm -f ${rmTargets.joinToString(" ")} 2>/dev/null || true")
                }
                append("rm -rf '$STAGING_TMP_DIR' 2>/dev/null || true")
            }
            val wrappedPid1Remove = wrapInPid1MountNamespace(pid1RemoveScript)

            if (!unmountOverlay) {
                return "$wrappedPid1Remove && $ksuCleanup"
            }

            val pid1UnmountScript = buildString {
                appendLine("SYS_DIR='$SYSTEM_CACERTS'")
                appendLine("APEX_DIR='$APEX_CONSCRYPT_CACERTS'")
                appendLine("if [ -d \"\$APEX_DIR\" ]; then")
                appendLine("  for ZNAME in zygote zygote64 webview_zygote; do")
                appendLine("    for ZPID in \$(pidof \"\$ZNAME\" 2>/dev/null || true); do")
                appendLine("      if [ -r \"/proc/\$ZPID/ns/mnt\" ] && grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$ZPID/mounts\" 2>/dev/null; then")
                appendLine("        nsenter --mount=\"/proc/\$ZPID/ns/mnt\" -- umount -l \"\$APEX_DIR\" 2>/dev/null || true")
                appendLine("      fi")
                appendLine("      (ps -A -o pid=,ppid= 2>/dev/null || ps -o pid,ppid 2>/dev/null) | while read -r CPID CPPID; do")
                appendLine("        if [ \"\$CPPID\" = \"\$ZPID\" ] && [ -r \"/proc/\$CPID/ns/mnt\" ]; then")
                appendLine("          if grep -q \" \$APEX_DIR tmpfs \" \"/proc/\$CPID/mounts\" 2>/dev/null; then")
                appendLine("            nsenter --mount=\"/proc/\$CPID/ns/mnt\" -- umount -l \"\$APEX_DIR\" 2>/dev/null || true")
                appendLine("          fi")
                appendLine("        fi")
                appendLine("      done")
                appendLine("    done")
                appendLine("  done")
                appendLine("  if grep -q \" \$APEX_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
                appendLine("    umount -l \"\$APEX_DIR\" 2>/dev/null || true")
                appendLine("  fi")
                appendLine("fi")
                appendLine("if grep -q \" \$SYS_DIR tmpfs \" /proc/mounts 2>/dev/null; then")
                appendLine("  umount -l \"\$SYS_DIR\" 2>/dev/null || true")
                append("fi")
            }
            val wrappedPid1Unmount = wrapInPid1MountNamespace(pid1UnmountScript)
            return "$wrappedPid1Remove && $ksuCleanup && if [ \"\$HAS_CERTS\" = \"0\" ]; then $wrappedPid1Unmount; fi"
        }

        /**
         * Builds a single root shell probe inspecting PID 1's system/APEX CA store, KernelSU
         * module, user CA store, `/data/local/tmp/cert-der.crt` DER staging, and global HTTP proxy.
         */
        fun buildEnvironmentProbeCommand(certFileName: String?): String {
            val safeCertName = certFileName?.let { requireValidCertFileName(it) }
            val pid1ProbeScript = buildString {
                appendLine("if [ -d '$APEX_CONSCRYPT_CACERTS' ]; then echo 'APEX_PRESENT=1'; else echo 'APEX_PRESENT=0'; fi")
                appendLine("if grep -q ' $SYSTEM_CACERTS tmpfs ' /proc/mounts 2>/dev/null; then echo 'SYS_TMPFS=1'; else echo 'SYS_TMPFS=0'; fi")
                appendLine("if grep -q ' $APEX_CONSCRYPT_CACERTS tmpfs ' /proc/mounts 2>/dev/null; then echo 'APEX_TMPFS=1'; else echo 'APEX_TMPFS=0'; fi")
                if (safeCertName != null) {
                    appendLine(
                        "if [ -f '$APEX_CONSCRYPT_CACERTS/$safeCertName' ]; then " +
                            "echo \"APEX_CERT_SHA=\$(sha256sum '$APEX_CONSCRYPT_CACERTS/$safeCertName' 2>/dev/null | cut -d' ' -f1)\"; " +
                            "else echo 'APEX_CERT_SHA=MISSING'; fi",
                    )
                    append(
                        "if [ -f '$SYSTEM_CACERTS/$safeCertName' ]; then " +
                            "echo \"SYS_CERT_SHA=\$(sha256sum '$SYSTEM_CACERTS/$safeCertName' 2>/dev/null | cut -d' ' -f1)\"; " +
                            "else echo 'SYS_CERT_SHA=MISSING'; fi",
                    )
                }
            }
            val wrappedPid1 = wrapInPid1MountNamespace(pid1ProbeScript)

            return buildString {
                appendLine("if id 2>/dev/null | grep -q 'uid=0'; then echo 'ROOT=1'; else echo 'ROOT=0'; exit 0; fi")
                appendLine(
                    "if [ -d '/data/adb/ksu' ] || [ -d '$KSU_MODULES_DIR' ] || [ -x '/data/adb/ksud' ]; then " +
                        "echo 'KSU=1'; else echo 'KSU=0'; fi",
                )
                appendLine(wrappedPid1)
                appendLine(
                    "if [ -d '$KSU_MODULE_DIR' ]; then " +
                        "echo 'KSU_MODULE_PRESENT=1'; " +
                        "KSU_FILES=\"\"; " +
                        "for f in '$KSU_MODULE_SYSTEM_CACERTS'/*.0 '$KSU_MODULE_LEGACY_CACERTS'/*.0; do " +
                        "[ -f \"\$f\" ] && KSU_FILES=\"\${KSU_FILES}\${KSU_FILES:+,}\$(basename \"\$f\")\"; " +
                        "done; " +
                        "echo \"KSU_CERT_FILES=\$KSU_FILES\"; " +
                        "else echo 'KSU_MODULE_PRESENT=0'; echo 'KSU_CERT_FILES='; fi",
                )
                if (safeCertName != null) {
                    appendLine(
                        "if [ -f '$KSU_MODULE_SYSTEM_CACERTS/$safeCertName' ]; then " +
                            "echo \"KSU_CERT_SHA=\$(sha256sum '$KSU_MODULE_SYSTEM_CACERTS/$safeCertName' 2>/dev/null | cut -d' ' -f1)\"; " +
                            "elif [ -f '$KSU_MODULE_LEGACY_CACERTS/$safeCertName' ]; then " +
                            "echo \"KSU_CERT_SHA=\$(sha256sum '$KSU_MODULE_LEGACY_CACERTS/$safeCertName' 2>/dev/null | cut -d' ' -f1)\"; " +
                            "else echo 'KSU_CERT_SHA=MISSING'; fi",
                    )
                    appendLine(
                        "if [ -d '$KSU_MODULE_DIR' ] && [ -f '$KSU_MODULE_DIR/service.sh' ]; then " +
                            "echo 'KSU_MODULE_EXISTS=1'; else echo 'KSU_MODULE_EXISTS=0'; fi",
                    )
                    appendLine(
                        "if [ -f '$USER_CACERTS_ADDED_DIR/$safeCertName' ]; then " +
                            "echo \"USER_CERT_SHA=\$(sha256sum '$USER_CACERTS_ADDED_DIR/$safeCertName' 2>/dev/null | cut -d' ' -f1)\"; " +
                            "else echo 'USER_CERT_SHA=MISSING'; fi",
                    )
                }
                appendLine(
                    "if [ -f '$STAGED_DER_PATH' ]; then " +
                        "echo \"DER_STAGED_SHA=\$(sha256sum '$STAGED_DER_PATH' 2>/dev/null | cut -d' ' -f1)\"; " +
                        "else echo 'DER_STAGED_SHA=MISSING'; fi",
                )
                append("echo \"GLOBAL_HTTP_PROXY=\$(settings get global http_proxy 2>/dev/null || true)\"")
            }
        }

        /**
         * Pure parser for root probe output enforcing strict dual-format SHA-256 verification:
         * - `/data/local/tmp/cert-der.crt` matches strictly against [expectedDerSha256Hex].
         * - System / APEX / KernelSU `<hash>.0` PEM files match strictly against [expectedPemSha256Hex].
         * - User store `/data/misc/user/0/cacerts-added/<hash>.0` matches either
         *   [expectedDerSha256Hex] or [expectedPemSha256Hex].
         */
        fun parseSystemAndStagingProbe(
            stdout: String,
            expectedDerSha256Hex: String?,
            expectedPemSha256Hex: String?,
            expectedCertFileName: String?,
        ): SslEnvironmentStatus {
            val fields = parseKeyValueLines(stdout)
            val rootAvailable = fields["ROOT"] == "1"
            if (!rootAvailable) {
                return SslEnvironmentStatus(
                    rootAvailable = false,
                    kernelSuDetected = false,
                    apexConscryptPresent = false,
                    userStoreStatus = CertStoreStatus.UNAVAILABLE,
                    userStoreDetail = "Root access not available to inspect $USER_CACERTS_ADDED_DIR",
                    systemStoreStatus = CertStoreStatus.ROOT_DENIED,
                    systemStoreDetail = "Root access denied. Grant root to FridaScope in KernelSU / Magisk.",
                    systemPersistentModuleInstalled = false,
                    derStagingStatus = StagingStatus.ERROR,
                    derStagingDetail = "Root access required to inspect or stage $STAGED_DER_PATH",
                    activeGlobalHttpProxy = null,
                )
            }

            val expectedDer = expectedDerSha256Hex?.trim()?.lowercase(Locale.US)
                ?.takeIf { SHA256_HEX_REGEX.matches(it) }
            val expectedPem = expectedPemSha256Hex?.trim()?.lowercase(Locale.US)
                ?.takeIf { SHA256_HEX_REGEX.matches(it) }

            val ksuDetected = fields["KSU"] == "1"
            val apexPresent = fields["APEX_PRESENT"] == "1"
            val systemTmpfsMounted = fields["SYS_TMPFS"] == "1"
            val apexTmpfsMounted = fields["APEX_TMPFS"] == "1"
            val ksuModulePresent = fields["KSU_MODULE_PRESENT"] == "1"
            val detectedKsuCertFiles = fields["KSU_CERT_FILES"]
                ?.split(',')
                ?.map { it.trim() }
                ?.filter { isValidCertFileName(it) }
                ?.distinct()
                ?: emptyList()
            val apexSha = extractSha256Token(fields["APEX_CERT_SHA"])
            val sysSha = extractSha256Token(fields["SYS_CERT_SHA"])
            val ksuSha = extractSha256Token(fields["KSU_CERT_SHA"])
            val ksuModuleFlag = fields["KSU_MODULE_EXISTS"]
            val userSha = extractSha256Token(fields["USER_CERT_SHA"])
            val derSha = extractSha256Token(fields["DER_STAGED_SHA"])
            val activeProxy = AndroidProxySettingsController.normalizeGlobalProxyValue(
                fields["GLOBAL_HTTP_PROXY"],
            )

            // 1. DER staging (/data/local/tmp/cert-der.crt): strictly DER SHA-256
            val (derStatus, derDetail) = when {
                derSha == null -> StagingStatus.NOT_STAGED to "Not staged at $STAGED_DER_PATH"
                expectedDer != null && derSha == expectedDer ->
                    StagingStatus.STAGED_MATCHED to "Staged at $STAGED_DER_PATH (DER SHA-256 verified)"
                expectedDer == null ->
                    StagingStatus.STALE to "File exists at $STAGED_DER_PATH, but no active local CA exists"
                else ->
                    StagingStatus.STALE to "Staged $STAGED_DER_PATH does not match active local CA DER"
            }

            // 2. System / APEX Conscrypt store (<hash>.0 PEM): strictly PEM SHA-256
            val targetStorePath = if (apexPresent) APEX_CONSCRYPT_CACERTS else SYSTEM_CACERTS
            val liveSha = if (apexPresent) apexSha else sysSha
            val liveMatches = expectedPem != null && liveSha != null && liveSha == expectedPem
            val ksuMatches = expectedPem != null && ksuSha != null && ksuSha == expectedPem
            val ksuModuleInstalled = ksuMatches && (ksuModuleFlag != "0")

            val (systemStatus, systemDetail) = when {
                liveMatches && ksuModuleInstalled ->
                    CertStoreStatus.INSTALLED_PERSISTENT to
                        "Installed in $targetStorePath and persisted via KernelSU module"
                liveMatches ->
                    CertStoreStatus.INSTALLED to
                        "Installed live in $targetStorePath (re-apply after reboot)"
                apexPresent && apexSha == null && sysSha != null && expectedPem != null && sysSha == expectedPem ->
                    CertStoreStatus.STALE to
                        "Present in $SYSTEM_CACERTS but not bind-mounted into $APEX_CONSCRYPT_CACERTS"
                ksuMatches && liveSha == null ->
                    CertStoreStatus.STALE to
                        "Persisted in KernelSU module but not mounted live in $targetStorePath yet"
                liveSha != null || ksuSha != null || (apexPresent && sysSha != null) ->
                    CertStoreStatus.STALE to if (expectedPem == null) {
                        "Certificate file present in system store, but no active local CA exists"
                    } else {
                        "Outdated or mismatched certificate found in $targetStorePath (PEM SHA-256 mismatch)"
                    }
                else ->
                    CertStoreStatus.NOT_INSTALLED to "Not installed in $targetStorePath"
            }

            // 3. User store (/data/misc/user/0/cacerts-added/<hash>.0): matches DER or PEM SHA-256
            val certLabel = expectedCertFileName ?: "<hash>.0"
            val userMatches = userSha != null && (
                (expectedDer != null && userSha == expectedDer) ||
                    (expectedPem != null && userSha == expectedPem)
                )
            val (userStatus, userDetail) = when {
                userMatches ->
                    CertStoreStatus.INSTALLED to "Installed in user store ($USER_CACERTS_ADDED_DIR/$certLabel)"
                userSha != null ->
                    CertStoreStatus.STALE to if (expectedDer == null && expectedPem == null) {
                        "Certificate exists in $USER_CACERTS_ADDED_DIR, but no active local CA exists"
                    } else {
                        "Outdated or mismatched certificate found in $USER_CACERTS_ADDED_DIR/$certLabel"
                    }
                else ->
                    CertStoreStatus.NOT_INSTALLED to "Not installed in Android user certificate store"
            }

            return SslEnvironmentStatus(
                rootAvailable = true,
                kernelSuDetected = ksuDetected,
                apexConscryptPresent = apexPresent,
                userStoreStatus = userStatus,
                userStoreDetail = userDetail,
                systemStoreStatus = systemStatus,
                systemStoreDetail = systemDetail,
                systemPersistentModuleInstalled = ksuModuleInstalled,
                derStagingStatus = derStatus,
                derStagingDetail = derDetail,
                activeGlobalHttpProxy = activeProxy,
                systemTmpfsMounted = systemTmpfsMounted,
                apexTmpfsMounted = apexTmpfsMounted,
                ksuModulePresent = ksuModulePresent,
                detectedKsuCertFiles = detectedKsuCertFiles,
            )
        }

        internal fun wrapInPid1MountNamespace(innerScript: String): String {
            val escaped = singleQuoteEscape(innerScript)
            return "if command -v nsenter >/dev/null 2>&1 && [ -r /proc/1/ns/mnt ]; then " +
                "nsenter --mount=/proc/1/ns/mnt -- sh -c $escaped; " +
                "else sh -c $escaped; fi"
        }

        internal fun singleQuoteEscape(script: String): String =
            "'" + script.replace("'", "'\\''") + "'"

        private fun parseKeyValueLines(stdout: String): Map<String, String> {
            val result = LinkedHashMap<String, String>()
            for (rawLine in stdout.lineSequence()) {
                val idx = rawLine.indexOf('=')
                if (idx <= 0) continue
                val key = rawLine.substring(0, idx).trim()
                val value = rawLine.substring(idx + 1).trim()
                if (key.isNotEmpty()) {
                    result[key] = value
                }
            }
            return result
        }

        private fun extractSha256Token(raw: String?): String? {
            if (raw.isNullOrBlank()) return null
            val trimmed = raw.trim()
            if (trimmed.equals("MISSING", ignoreCase = true)) return null
            val match = SHA256_TOKEN_REGEX.find(trimmed) ?: return null
            return match.groupValues[1].lowercase(Locale.US)
        }

        private fun extractPositiveLongToken(raw: String?): Long? {
            if (raw.isNullOrBlank()) return null
            return raw.trim()
                .split(Regex("\\s+"))
                .firstNotNullOfOrNull { it.toLongOrNull()?.takeIf { n -> n > 0L } }
        }

        private fun mergeAndroidUserStoreCheck(
            base: SslEnvironmentStatus,
            androidCheck: AndroidUserStoreCheck?,
        ): SslEnvironmentStatus {
            if (androidCheck == null) return base
            return when {
                androidCheck.status == CertStoreStatus.INSTALLED -> base.copy(
                    userStoreStatus = CertStoreStatus.INSTALLED,
                    userStoreDetail = androidCheck.detail,
                )
                androidCheck.status == CertStoreStatus.STALE &&
                    base.userStoreStatus != CertStoreStatus.INSTALLED -> base.copy(
                    userStoreStatus = CertStoreStatus.STALE,
                    userStoreDetail = androidCheck.detail,
                )
                androidCheck.status == CertStoreStatus.NOT_INSTALLED &&
                    base.userStoreStatus == CertStoreStatus.UNAVAILABLE -> base.copy(
                    userStoreStatus = CertStoreStatus.NOT_INSTALLED,
                    userStoreDetail = androidCheck.detail,
                )
                else -> base
            }
        }

        internal fun inspectAndroidCaStoreUserCerts(caInfo: CaCertificateInfo?): AndroidUserStoreCheck? {
            if (caInfo == null) return null
            return runCatching {
                val keyStore = KeyStore.getInstance("AndroidCAStore")
                keyStore.load(null, null)
                val expectedDer = caInfo.derSha256Hex.lowercase(Locale.US)
                val expectedHash = caInfo.subjectHashOld.lowercase(Locale.US)
                var foundStaleHashMatch = false

                val aliases = keyStore.aliases()
                while (aliases.hasMoreElements()) {
                    val alias = aliases.nextElement()
                    if (!alias.startsWith("user:")) continue
                    val cert = keyStore.getCertificate(alias) as? X509Certificate ?: continue
                    val certDerSha = LocalCaGenerator.computeSha256Hex(cert.encoded)
                    if (certDerSha == expectedDer) {
                        return@runCatching AndroidUserStoreCheck(
                            status = CertStoreStatus.INSTALLED,
                            detail = "Installed in AndroidCAStore ($alias)",
                        )
                    }
                    if (LocalCaGenerator.computeSubjectHashOld(cert) == expectedHash) {
                        foundStaleHashMatch = true
                    }
                }

                if (foundStaleHashMatch) {
                    AndroidUserStoreCheck(
                        status = CertStoreStatus.STALE,
                        detail = "Outdated certificate with matching subject hash found in AndroidCAStore",
                    )
                } else {
                    AndroidUserStoreCheck(
                        status = CertStoreStatus.NOT_INSTALLED,
                        detail = "Not installed in Android user certificate store",
                    )
                }
            }.getOrNull()
        }
    }
}
