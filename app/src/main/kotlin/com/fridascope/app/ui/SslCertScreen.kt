package com.fridascope.app.ui

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.fridascope.app.AppPreferences
import com.fridascope.app.FridaScopeViewModel
import com.fridascope.app.isDanglingLoopbackProxy
import com.fridascope.app.ssl.CertStoreStatus
import com.fridascope.app.ssl.SslCertInstallManager
import com.fridascope.app.ssl.StagingStatus
import com.fridascope.engine.proxy.ProxyStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SslCertScreen(
    vm: FridaScopeViewModel,
) {
    val caInfo by vm.caInfo.collectAsStateWithLifecycle()
    val envStatus by vm.sslEnvStatus.collectAsStateWithLifecycle()
    val restoreState by vm.sslRestoreState.collectAsStateWithLifecycle()
    val busyAction by vm.sslBusyAction.collectAsStateWithLifecycle()
    val sslMessage by vm.sslMessage.collectAsStateWithLifecycle()
    val proxyState by vm.proxyState.collectAsStateWithLifecycle()
    val proxyPort by vm.proxyPort.collectAsStateWithLifecycle()
    val autoGlobalProxy by vm.autoGlobalProxy.collectAsStateWithLifecycle()
    val kernelSuPersistCa by vm.kernelSuPersistCa.collectAsStateWithLifecycle()
    val activeGlobalHttpProxy by vm.activeGlobalHttpProxy.collectAsStateWithLifecycle()

    var portDraft by remember(proxyPort) { mutableStateOf(proxyPort.toString()) }
    val parsedPort = AppPreferences.parseValidPort(portDraft)
    val portInvalid = portDraft.isNotBlank() && parsedPort == null

    var showReplaceConfirm by remember { mutableStateOf(false) }
    var showRemoveConfirm by remember { mutableStateOf(false) }
    var showRestoreConfirm by remember { mutableStateOf(false) }

    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current

    val isBusy = busyAction != null
    val isProxyRunning = proxyState.status == ProxyStatus.RUNNING
    val isDanglingGlobal = isDanglingLoopbackProxy(
        activeGlobalProxy = activeGlobalHttpProxy,
        proxyRunning = isProxyRunning,
    )

    LaunchedEffect(Unit) {
        vm.refreshSslStatus()
    }

    LaunchedEffect(sslMessage) {
        val msg = sslMessage ?: return@LaunchedEffect
        snackbarHostState.showSnackbar(msg)
        vm.clearSslMessage()
    }

    val userCertInstallLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult(),
    ) {
        vm.refreshSslStatus()
    }

    val exportDerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/x-x509-ca-cert"),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            writeExportedCaToUri(
                context = context,
                vm = vm,
                uri = uri,
                pem = false,
                snackbarHostState = snackbarHostState,
            )
        }
    }

    val exportPemLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/x-pem-file"),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            writeExportedCaToUri(
                context = context,
                vm = vm,
                uri = uri,
                pem = true,
                snackbarHostState = snackbarHostState,
            )
        }
    }

    val copyValue: (String, String) -> Unit = { label, value ->
        clipboard.setText(AnnotatedString(value))
        scope.launch {
            snackbarHostState.showSnackbar("Copied $label")
        }
    }

    Scaffold(
        containerColor = FridaColors.Background,
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 14.dp, vertical = 10.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Header row
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Icon(
                        imageVector = Icons.Default.Lock,
                        contentDescription = "SSL & Proxy",
                        tint = if (isProxyRunning) FridaColors.Primary else FridaColors.Secondary,
                    )
                    Column {
                        Text(
                            text = "SSL & Inspection Proxy",
                            style = MaterialTheme.typography.headlineSmall,
                            color = FridaColors.TextPrimary,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "Local CA lifecycle, Android 17 / KernelSU stores & HTTP/HTTPS proxy",
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.TextMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                OutlinedButton(
                    onClick = { vm.refreshSslStatus() },
                    enabled = !isBusy,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = "Refresh status",
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("Refresh", style = MaterialTheme.typography.labelMedium)
                }
            }

            if (busyAction != null) {
                Surface(
                    color = FridaColors.SurfaceElevated,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, FridaColors.Secondary.copy(alpha = 0.45f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = busyAction ?: "",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.Secondary,
                        )
                        LinearProgressIndicator(
                            modifier = Modifier.fillMaxWidth(),
                            color = FridaColors.Primary,
                            trackColor = FridaColors.SurfaceBorder,
                        )
                    }
                }
            }

            // Dangling global proxy warning banner right at the top when applicable
            if (isDanglingGlobal && activeGlobalHttpProxy != null) {
                DanglingGlobalProxyBanner(
                    activeGlobalProxy = activeGlobalHttpProxy!!,
                    enabled = !isBusy,
                    onClear = { vm.clearGlobalHttpProxy() },
                )
            }

            // =========================================================================
            // 0. DEVICE STATE & ONE-TAP RESTORE CARD
            // =========================================================================
            val hasTrackedUserCerts = restoreState.installedUserCerts.isNotEmpty()
            val hasTrackedSystemCerts = restoreState.installedSystemCerts.isNotEmpty() ||
                (envStatus?.detectedKsuCertFiles?.isNotEmpty() == true) ||
                (envStatus?.isSystemOverlayActive == true) ||
                (envStatus?.ksuModulePresent == true)
            val isModified = (envStatus?.isDeviceModified == true) ||
                hasTrackedUserCerts ||
                hasTrackedSystemCerts ||
                restoreState.stagedDerByApp ||
                activeGlobalHttpProxy != null ||
                isProxyRunning

            SslCardSurface {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Device SSL State",
                            style = MaterialTheme.typography.titleMedium,
                            color = FridaColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = if (isModified) {
                                "FridaScope modifications detected on device"
                            } else {
                                "Device certificate stores and proxy match stock state"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextMuted,
                        )
                    }
                    SslStatusChip(
                        text = if (isModified) "MODIFIED" else "STOCK / CLEAN",
                        color = if (isModified) FridaColors.Warning else FridaColors.Primary,
                    )
                }

                val trackedItems = buildList {
                    if (envStatus?.isSystemOverlayActive == true) add("tmpfs overlay")
                    if (envStatus?.ksuModulePresent == true) add("KernelSU module")
                    val sysCount = (restoreState.installedSystemCerts + (envStatus?.detectedKsuCertFiles ?: emptyList())).size
                    if (sysCount > 0) add("$sysCount system cert(s)")
                    if (restoreState.installedUserCerts.isNotEmpty()) add("${restoreState.installedUserCerts.size} user cert(s)")
                    if (envStatus?.derStagingStatus == StagingStatus.STAGED_MATCHED || envStatus?.derStagingStatus == StagingStatus.STALE) {
                        add("cert-der.crt")
                    }
                    if (activeGlobalHttpProxy != null) add("proxy=$activeGlobalHttpProxy")
                }
                if (trackedItems.isNotEmpty()) {
                    Text(
                        text = "Active: ${trackedItems.joinToString(" · ")}",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.Warning,
                    )
                }

                OutlinedButton(
                    onClick = { showRestoreConfirm = true },
                    enabled = !isBusy,
                    border = BorderStroke(
                        1.dp,
                        if (isModified) FridaColors.Warning.copy(alpha = 0.8f) else FridaColors.SurfaceBorder,
                    ),
                    colors = ButtonDefaults.outlinedButtonColors(
                        contentColor = if (isModified) FridaColors.Warning else FridaColors.TextPrimary,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 9.dp),
                ) {
                    Icon(
                        imageVector = Icons.Default.Refresh,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "Restore Device SSL & Proxy",
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                    )
                }
            }

            // =========================================================================
            // 1. LOCAL CA CERTIFICATE CARD
            // =========================================================================
            SslSectionLabel("LOCAL CA CERTIFICATE")
            SslCardSurface {
                val activeCa = caInfo
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Managed Local CA",
                        style = MaterialTheme.typography.titleMedium,
                        color = FridaColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    SslStatusChip(
                        text = if (activeCa != null) "ACTIVE" else "NOT CREATED",
                        color = if (activeCa != null) FridaColors.Primary else FridaColors.TextMuted,
                    )
                }

                if (activeCa == null) {
                    Text(
                        text = "Generate an on-device X.509 v3 RSA-2048 CA certificate and private key stored privately in app storage. Private keys are never exported.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextMuted,
                    )
                    Button(
                        onClick = { vm.createOrReplaceCa(replace = false) },
                        enabled = !isBusy,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = FridaColors.Primary,
                            contentColor = FridaColors.Background,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Add,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Create Local CA", fontWeight = FontWeight.Bold)
                    }
                } else {
                    SslMetadataRow("Common Name", activeCa.commonName)
                    SslMetadataRow(
                        "Android Store File",
                        "${activeCa.androidCertFileName} (subject_hash_old: ${activeCa.subjectHashOld})",
                        onCopy = { copyValue("Android CA filename", activeCa.androidCertFileName) },
                    )
                    SslMetadataRow(
                        "Key & Validity",
                        "${activeCa.keyAlgorithm}-${activeCa.keySizeBits} · ${activeCa.notBeforeIso.take(10)} → ${activeCa.notAfterIso.take(10)}",
                    )
                    SslMetadataRow(
                        "SHA-256 Fingerprint",
                        activeCa.sha256Fingerprint,
                        onCopy = { copyValue("SHA-256 fingerprint", activeCa.sha256Fingerprint) },
                    )

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(
                            onClick = { showReplaceConfirm = true },
                            enabled = !isBusy,
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Default.Refresh,
                                contentDescription = null,
                                modifier = Modifier.size(15.dp),
                            )
                            Spacer(modifier = Modifier.width(5.dp))
                            Text("Replace CA", maxLines = 1)
                        }
                        OutlinedButton(
                            onClick = { showRemoveConfirm = true },
                            enabled = !isBusy,
                            border = BorderStroke(1.dp, FridaColors.Danger.copy(alpha = 0.7f)),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = FridaColors.Danger),
                            modifier = Modifier.weight(1f),
                            contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Default.Delete,
                                contentDescription = null,
                                modifier = Modifier.size(15.dp),
                            )
                            Spacer(modifier = Modifier.width(5.dp))
                            Text("Remove CA", maxLines = 1)
                        }
                    }
                }
            }

            // =========================================================================
            // 2. USER CERTIFICATE STORE CARD
            // =========================================================================
            SslSectionLabel("ANDROID USER CERTIFICATE STORE")
            SslCardSurface {
                val userStatus = envStatus?.userStoreStatus ?: CertStoreStatus.UNAVAILABLE
                val (userLabel, userColor) = certStoreBadge(userStatus)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "User Store (KeyChain)",
                        style = MaterialTheme.typography.titleMedium,
                        color = FridaColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    SslStatusChip(text = userLabel, color = userColor)
                }

                Text(
                    text = envStatus?.userStoreDetail
                        ?: "Tap Refresh to check Android user CA store status.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = {
                            scope.launch {
                                val intent = vm.buildUserCertInstallIntent()
                                if (intent == null) {
                                    snackbarHostState.showSnackbar("Create a local CA first.")
                                } else {
                                    runCatching { userCertInstallLauncher.launch(intent) }
                                        .onFailure { err ->
                                            snackbarHostState.showSnackbar(
                                                "Unable to launch KeyChain installer: ${err.message ?: "unsupported"}",
                                            )
                                        }
                                }
                            }
                        },
                        enabled = !isBusy && caInfo != null,
                        modifier = Modifier.weight(1.25f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Check,
                            contentDescription = null,
                            modifier = Modifier.size(15.dp),
                        )
                        Spacer(modifier = Modifier.width(5.dp))
                        Text("Install to User Store", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = { vm.removeUserStoreCert() },
                        enabled = !isBusy && (caInfo != null || hasTrackedUserCerts) && (envStatus?.rootAvailable == true),
                        modifier = Modifier.weight(0.9f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Text("Remove (Root)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }

            // =========================================================================
            // 3. SYSTEM / APEX CONSCRYPT STORE (ANDROID 17 / KERNELSU) CARD
            // =========================================================================
            SslSectionLabel("SYSTEM / APEX CONSCRYPT STORE (ANDROID 17 / KERNELSU)")
            SslCardSurface {
                val sysStatus = envStatus?.systemStoreStatus ?: CertStoreStatus.UNAVAILABLE
                val (sysLabel, sysColor) = certStoreBadge(sysStatus)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "System CA Store",
                        style = MaterialTheme.typography.titleMedium,
                        color = FridaColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    SslStatusChip(text = sysLabel, color = sysColor)
                }

                // Detection chips: Root, KernelSU, APEX Conscrypt
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    val rootOk = envStatus?.rootAvailable == true
                    SslStatusChip(
                        text = if (rootOk) "Root: OK" else "Root: Denied",
                        color = if (rootOk) FridaColors.Primary else FridaColors.Danger,
                    )
                    val ksuDetected = envStatus?.kernelSuDetected == true
                    SslStatusChip(
                        text = if (ksuDetected) "KernelSU: Detected" else "KernelSU: Not Detected",
                        color = if (ksuDetected) FridaColors.Secondary else FridaColors.TextMuted,
                    )
                    val apexPresent = envStatus?.apexConscryptPresent == true
                    SslStatusChip(
                        text = if (apexPresent) "APEX Conscrypt" else "Legacy /system",
                        color = if (apexPresent) FridaColors.Secondary else FridaColors.TextMuted,
                    )
                    val overlayActive = envStatus?.isSystemOverlayActive == true
                    SslStatusChip(
                        text = if (overlayActive) "Overlay: tmpfs" else "Store: stock ro",
                        color = if (overlayActive) FridaColors.Warning else FridaColors.Primary,
                    )
                }

                Text(
                    text = envStatus?.systemStoreDetail
                        ?: "Mounts tmpfs + SELinux labels in PID 1 namespace and propagates /apex/com.android.conscrypt/cacerts bind mounts to zygote.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(
                            text = "Persist via KernelSU Module",
                            style = MaterialTheme.typography.bodyMedium,
                            color = FridaColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = SslCertInstallManager.KSU_MODULE_DIR + "/service.sh",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.TextMuted,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Switch(
                        checked = kernelSuPersistCa,
                        onCheckedChange = { vm.setKernelSuPersistCa(it) },
                        enabled = !isBusy,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = FridaColors.Background,
                            checkedTrackColor = FridaColors.Primary,
                            uncheckedThumbColor = FridaColors.TextMuted,
                            uncheckedTrackColor = FridaColors.SurfaceElevated,
                        ),
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = { vm.installSystemStoreCert() },
                        enabled = !isBusy && caInfo != null && (envStatus?.rootAvailable == true),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = FridaColors.Primary,
                            contentColor = FridaColors.Background,
                        ),
                        modifier = Modifier.weight(1.2f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Text("Install to System Store", fontWeight = FontWeight.Bold, maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = { vm.removeSystemStoreCert() },
                        enabled = !isBusy && (caInfo != null || hasTrackedSystemCerts) && (envStatus?.rootAvailable == true),
                        border = BorderStroke(1.dp, FridaColors.Danger.copy(alpha = 0.6f)),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = FridaColors.Danger),
                        modifier = Modifier.weight(0.95f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Text("Remove & Unmount", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }

                Surface(
                    color = FridaColors.SurfaceElevated,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(1.dp, FridaColors.Secondary.copy(alpha = 0.35f)),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(10.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.Top,
                    ) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = "KernelSU note",
                            tint = FridaColors.Secondary,
                            modifier = Modifier
                                .padding(top = 1.dp)
                                .size(16.dp),
                        )
                        Text(
                            text = "KernelSU note: If a target app has \"Umount Modules\" enabled in KernelSU Manager, it may not see module overlays on boot. Disable Umount Modules for the inspected app (or re-tap Install after launching) so its mount namespace receives the APEX Conscrypt bind mount.",
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextPrimary,
                        )
                    }
                }
            }

            // =========================================================================
            // 4. EXTERNAL SCRIPT EXPORT & STAGING CARD
            // =========================================================================
            SslSectionLabel("EXTERNAL SCRIPT EXPORT & STAGING")
            SslCardSurface {
                val derStatus = envStatus?.derStagingStatus ?: StagingStatus.NOT_STAGED
                val (derLabel, derColor) = stagingBadge(derStatus)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "DER Staging & Public Export",
                            style = MaterialTheme.typography.titleMedium,
                            color = FridaColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = SslCertInstallManager.STAGED_DER_PATH,
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = FridaColors.Secondary,
                        )
                    }
                    SslStatusChip(text = derLabel, color = derColor)
                }

                Text(
                    text = envStatus?.derStagingDetail
                        ?: "Stage the public DER certificate to /data/local/tmp/cert-der.crt for external Frida/CodeShare scripts.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        onClick = { vm.stageDerCert() },
                        enabled = !isBusy && caInfo != null && (envStatus?.rootAvailable == true),
                        modifier = Modifier.weight(1.25f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Text("Stage DER (cert-der.crt)", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    OutlinedButton(
                        onClick = { vm.removeStagedDerCert() },
                        enabled = !isBusy && (envStatus?.rootAvailable == true),
                        modifier = Modifier.weight(0.85f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Text("Remove DER", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }

                HorizontalDivider(color = FridaColors.SurfaceBorder.copy(alpha = 0.7f))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            exportDerLauncher.launch("fridascope-ca.crt")
                        },
                        enabled = !isBusy && caInfo != null,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Share,
                            contentDescription = null,
                            modifier = Modifier.size(15.dp),
                        )
                        Spacer(modifier = Modifier.width(5.dp))
                        Text("Export DER", maxLines = 1)
                    }
                    OutlinedButton(
                        onClick = {
                            val pemName = caInfo?.androidCertFileName ?: "fridascope-ca.pem"
                            exportPemLauncher.launch(pemName)
                        },
                        enabled = !isBusy && caInfo != null,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Share,
                            contentDescription = null,
                            modifier = Modifier.size(15.dp),
                        )
                        Spacer(modifier = Modifier.width(5.dp))
                        Text("Export PEM (.0)", maxLines = 1)
                    }
                }
            }

            // =========================================================================
            // 5. LOCAL INSPECTION PROXY CARD
            // =========================================================================
            SslSectionLabel("LOCAL HTTP/HTTPS INSPECTION PROXY")
            SslCardSurface {
                val (proxyLabel, proxyColor) = when (proxyState.status) {
                    ProxyStatus.RUNNING -> "RUNNING :${proxyState.port ?: proxyPort}" to FridaColors.Primary
                    ProxyStatus.ERROR -> "ERROR" to FridaColors.Danger
                    ProxyStatus.STOPPED -> "STOPPED" to FridaColors.TextMuted
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "On-Device Inspection Proxy",
                            style = MaterialTheme.typography.titleMedium,
                            color = FridaColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "Loopback 127.0.0.1:${proxyState.port ?: proxyPort} · Correlates HTTP status + Frida call stacks",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isProxyRunning) FridaColors.Primary else FridaColors.TextMuted,
                        )
                    }
                    SslStatusChip(text = proxyLabel, color = proxyColor)
                }

                // Telemetry chips
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    SslStatusChip(
                        text = "Captured: ${proxyState.capturedCount}",
                        color = FridaColors.Secondary,
                    )
                    SslStatusChip(
                        text = "Active: ${proxyState.activeConnections}",
                        color = FridaColors.TextMuted,
                    )
                    SslStatusChip(
                        text = "Global http_proxy: ${activeGlobalHttpProxy ?: "unset"}",
                        color = when {
                            isDanglingGlobal -> FridaColors.Danger
                            activeGlobalHttpProxy != null -> FridaColors.Primary
                            else -> FridaColors.TextMuted
                        },
                    )
                }

                proxyState.lastError?.takeIf { it.isNotBlank() }?.let { err ->
                    Surface(
                        color = FridaColors.DangerSurface,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, FridaColors.DangerBorder),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "Proxy error: $err",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            color = Color(0xFFFF8A80),
                            modifier = Modifier.padding(10.dp),
                        )
                    }
                }

                // Listening port editor
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = portDraft,
                        onValueChange = { input ->
                            portDraft = input.filter { it.isDigit() }.take(5)
                        },
                        enabled = !isProxyRunning && !isBusy,
                        prefix = {
                            Text(
                                text = "127.0.0.1:",
                                fontFamily = FontFamily.Monospace,
                                color = FridaColors.TextMuted,
                            )
                        },
                        singleLine = true,
                        isError = portInvalid,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = {
                            val nextPort = parsedPort ?: return@Button
                            if (vm.setProxyPort(nextPort)) {
                                scope.launch {
                                    snackbarHostState.showSnackbar("Local proxy port set to 127.0.0.1:$nextPort")
                                }
                            }
                        },
                        enabled = !isProxyRunning && !isBusy && parsedPort != null && parsedPort != proxyPort,
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                    ) {
                        Text("Apply")
                    }
                }
                if (portInvalid) {
                    Text(
                        text = "Enter a valid TCP port between 1 and 65535.",
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.Danger,
                    )
                } else if (proxyPort != AppPreferences.DEFAULT_PROXY_PORT && !isProxyRunning) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End,
                    ) {
                        TextButton(
                            onClick = {
                                portDraft = AppPreferences.DEFAULT_PROXY_PORT.toString()
                                vm.setProxyPort(AppPreferences.DEFAULT_PROXY_PORT)
                            },
                        ) {
                            Text("Reset to ${AppPreferences.DEFAULT_PROXY_PORT}", color = FridaColors.Secondary)
                        }
                    }
                }

                // Auto-apply Android global HTTP proxy toggle
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .padding(end = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Text(
                            text = "Auto-apply Android Global HTTP Proxy (Root)",
                            style = MaterialTheme.typography.bodyMedium,
                            color = FridaColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "Sets settings global http_proxy 127.0.0.1:$proxyPort on Start and clears it on Stop.",
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextMuted,
                        )
                    }
                    Switch(
                        checked = autoGlobalProxy,
                        onCheckedChange = { vm.setAutoGlobalProxy(it) },
                        enabled = !isBusy,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = FridaColors.Background,
                            checkedTrackColor = FridaColors.Primary,
                            uncheckedThumbColor = FridaColors.TextMuted,
                            uncheckedTrackColor = FridaColors.SurfaceElevated,
                        ),
                    )
                }

                // Start / Stop Proxy button
                if (isProxyRunning) {
                    Button(
                        onClick = { vm.stopLocalProxy() },
                        enabled = !isBusy,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = Color(0xFFD32F2F),
                            contentColor = Color.White,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Close,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Stop Local Proxy", fontWeight = FontWeight.Bold)
                    }
                } else {
                    Button(
                        onClick = { vm.startLocalProxy() },
                        enabled = !isBusy,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = FridaColors.Primary,
                            contentColor = FridaColors.Background,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(
                            imageVector = Icons.Default.PlayArrow,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("Start Local Proxy (127.0.0.1:$proxyPort)", fontWeight = FontWeight.Bold)
                    }
                }

                // Always-available recovery button whenever any global http_proxy is active
                if (activeGlobalHttpProxy != null) {
                    OutlinedButton(
                        onClick = { vm.clearGlobalHttpProxy() },
                        enabled = !isBusy,
                        border = BorderStroke(1.dp, FridaColors.Warning.copy(alpha = 0.75f)),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = FridaColors.Warning),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Warning,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "Clear Global Proxy ($activeGlobalHttpProxy)",
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
        }
    }

    if (showReplaceConfirm) {
        AlertDialog(
            onDismissRequest = { showReplaceConfirm = false },
            containerColor = FridaColors.Surface,
            title = {
                Text(
                    text = "Replace Local CA?",
                    color = FridaColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Text(
                    text = "Generating a new CA key pair invalidates previously installed certificates in User/System stores and /data/local/tmp/cert-der.crt. You will need to re-install and re-stage the new CA.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showReplaceConfirm = false
                        vm.createOrReplaceCa(replace = true)
                    },
                ) {
                    Text("Replace CA")
                }
            },
            dismissButton = {
                TextButton(onClick = { showReplaceConfirm = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (showRemoveConfirm) {
        AlertDialog(
            onDismissRequest = { showRemoveConfirm = false },
            containerColor = FridaColors.Surface,
            title = {
                Text(
                    text = "Remove Local CA?",
                    color = FridaColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Text(
                    text = if (isProxyRunning) {
                        "This deletes the local CA certificate and private key from FridaScope. The running local proxy will be stopped automatically first."
                    } else {
                        "This deletes the local CA certificate and private key from FridaScope app storage. Installed copies in Android certificate stores can be removed separately."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showRemoveConfirm = false
                        vm.removeCa()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = Color(0xFFD32F2F),
                        contentColor = Color.White,
                    ),
                ) {
                    Text("Remove")
                }
            },
            dismissButton = {
                TextButton(onClick = { showRemoveConfirm = false }) {
                    Text("Cancel")
                }
            },
        )
    }

    if (showRestoreConfirm) {
        AlertDialog(
            onDismissRequest = { showRestoreConfirm = false },
            containerColor = FridaColors.Surface,
            title = {
                Text(
                    text = "Restore Device SSL & Proxy?",
                    color = FridaColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Text(
                    text = "Stops the local proxy, restores Android's original global http_proxy setting, removes all FridaScope-installed CA certificates from User & System/APEX stores, removes the KernelSU module, lazily unmounts FridaScope's tmpfs overlays so the stock read-only OS stores are restored, and deletes /data/local/tmp/cert-der.crt. Restart apps (or reboot) for cached TLS contexts to refresh.",
                    style = MaterialTheme.typography.bodySmall,
                    color = FridaColors.TextMuted,
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showRestoreConfirm = false
                        vm.restoreDeviceSslAndProxy(deleteLocalCa = false)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = FridaColors.Primary,
                        contentColor = FridaColors.Background,
                    ),
                ) {
                    Text("Restore Device")
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(
                        onClick = {
                            showRestoreConfirm = false
                            vm.restoreDeviceSslAndProxy(deleteLocalCa = true)
                        },
                    ) {
                        Text("Restore & Delete CA", color = FridaColors.Danger)
                    }
                    TextButton(onClick = { showRestoreConfirm = false }) {
                        Text("Cancel", color = FridaColors.TextMuted)
                    }
                }
            },
        )
    }
}

@Composable
private fun DanglingGlobalProxyBanner(
    activeGlobalProxy: String,
    enabled: Boolean,
    onClear: () -> Unit,
) {
    Surface(
        color = FridaColors.DangerSurface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, FridaColors.DangerBorder),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    imageVector = Icons.Default.Warning,
                    contentDescription = "Dangling proxy warning",
                    tint = FridaColors.Danger,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = "DANGLING GLOBAL HTTP PROXY DETECTED",
                    fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,
                    color = Color(0xFFFF8A80),
                )
            }
            Text(
                text = "Android global http_proxy is still set to $activeGlobalProxy while FridaScope's local proxy is STOPPED. Device network requests may fail until cleared or the proxy is restarted.",
                style = MaterialTheme.typography.bodySmall,
                color = FridaColors.TextPrimary,
            )
            Button(
                onClick = onClear,
                enabled = enabled,
                colors = ButtonDefaults.buttonColors(
                    containerColor = FridaColors.Warning,
                    contentColor = FridaColors.Background,
                ),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
            ) {
                Text("Clear Global Proxy Now", fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun SslSectionLabel(title: String) {
    Text(
        text = title,
        style = MaterialTheme.typography.labelSmall,
        fontFamily = FontFamily.Monospace,
        fontWeight = FontWeight.Bold,
        color = FridaColors.Secondary,
        modifier = Modifier.padding(horizontal = 2.dp),
    )
}

@Composable
private fun SslCardSurface(
    content: @Composable () -> Unit,
) {
    Surface(
        color = FridaColors.Surface,
        shape = RoundedCornerShape(10.dp),
        border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            content()
        }
    }
}

@Composable
private fun SslStatusChip(
    text: String,
    color: Color,
) {
    Surface(
        color = color.copy(alpha = 0.16f),
        shape = RoundedCornerShape(5.dp),
        border = BorderStroke(1.dp, color.copy(alpha = 0.55f)),
    ) {
        Text(
            text = text,
            fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.dp),
        )
    }
}

@Composable
private fun SslMetadataRow(
    label: String,
    value: String,
    onCopy: (() -> Unit)? = null,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(FridaColors.Background, RoundedCornerShape(6.dp))
            .padding(horizontal = 10.dp, vertical = 7.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.labelSmall,
                color = FridaColors.Secondary,
                fontWeight = FontWeight.SemiBold,
            )
            if (onCopy != null) {
                TextButton(
                    onClick = onCopy,
                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 0.dp),
                    modifier = Modifier.height(22.dp),
                ) {
                    Text(
                        text = "Copy",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.Primary,
                    )
                }
            }
        }
        SelectionContainer {
            Text(
                text = value,
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = FridaColors.TextPrimary,
            )
        }
    }
}

private fun certStoreBadge(status: CertStoreStatus): Pair<String, Color> = when (status) {
    CertStoreStatus.INSTALLED_PERSISTENT -> "INSTALLED + PERSISTENT" to FridaColors.Primary
    CertStoreStatus.INSTALLED -> "INSTALLED" to FridaColors.Primary
    CertStoreStatus.STALE -> "STALE" to FridaColors.Warning
    CertStoreStatus.NOT_INSTALLED -> "NOT INSTALLED" to FridaColors.TextMuted
    CertStoreStatus.ROOT_DENIED -> "ROOT DENIED" to FridaColors.Danger
    CertStoreStatus.UNAVAILABLE -> "UNAVAILABLE" to FridaColors.TextMuted
}

private fun stagingBadge(status: StagingStatus): Pair<String, Color> = when (status) {
    StagingStatus.STAGED_MATCHED -> "STAGED" to FridaColors.Primary
    StagingStatus.STALE -> "STALE" to FridaColors.Warning
    StagingStatus.NOT_STAGED -> "NOT STAGED" to FridaColors.TextMuted
    StagingStatus.ERROR -> "ERROR" to FridaColors.Danger
}

private suspend fun writeExportedCaToUri(
    context: Context,
    vm: FridaScopeViewModel,
    uri: Uri,
    pem: Boolean,
    snackbarHostState: SnackbarHostState,
) {
    val exported = vm.resolveCaExportBytes(pem = pem)
    if (exported == null) {
        snackbarHostState.showSnackbar("No active local CA certificate to export")
        return
    }
    val (suggestedName, bytes) = exported
    val writeResult = withContext(Dispatchers.IO) {
        runCatching {
            context.contentResolver.openOutputStream(uri)?.use { out ->
                out.write(bytes)
                out.flush()
            } ?: error("Unable to open output stream")
            val displayName = resolveExportDisplayName(context, uri) ?: suggestedName
            displayName to bytes.size
        }
    }
    writeResult.fold(
        onSuccess = { (name, size) ->
            val fmt = if (pem) "PEM" else "DER"
            snackbarHostState.showSnackbar("Exported $fmt CA to $name ($size bytes)")
        },
        onFailure = { err ->
            snackbarHostState.showSnackbar("Export failed: ${err.message ?: "I/O error"}")
        },
    )
}

private fun resolveExportDisplayName(context: Context, uri: Uri): String? {
    return runCatching {
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) cursor.getString(idx) else null
            } else {
                null
            }
        }
    }.getOrNull() ?: uri.lastPathSegment
}
