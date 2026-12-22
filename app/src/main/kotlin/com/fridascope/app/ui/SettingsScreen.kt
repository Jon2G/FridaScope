package com.fridascope.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.fridascope.app.AppPreferences
import com.fridascope.app.BuildConfig
import com.fridascope.app.FridaScopeViewModel
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(
    vm: FridaScopeViewModel,
    onOpenAbout: () -> Unit,
    onOpenCodeShare: () -> Unit = {},
) {
    val avoidRootDetection by vm.avoidRootDetection.collectAsStateWithLifecycle()
    val captureNetworkBodies by vm.captureNetworkBodies.collectAsStateWithLifecycle()
    val fridaPort by vm.fridaPort.collectAsStateWithLifecycle()
    val codeShareLibrary by vm.codeShareLibrary.collectAsStateWithLifecycle()
    val enabledCodeShareCount = remember(codeShareLibrary) { codeShareLibrary.count { it.enabled } }
    var portDraft by remember(fridaPort) { mutableStateOf(fridaPort.toString()) }
    val parsedPort = AppPreferences.parseValidPort(portDraft)
    val portInvalid = portDraft.isNotBlank() && parsedPort == null
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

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
            // Top Bar: Title
            Text(
                text = "Settings",
                style = MaterialTheme.typography.headlineSmall,
                color = FridaColors.TextPrimary,
                fontWeight = FontWeight.Bold,
            )

            // Instrumentation section
            Text(
                text = "INSTRUMENTATION",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = FridaColors.Secondary,
                modifier = Modifier.padding(horizontal = 2.dp),
            )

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
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = "Avoid root detection",
                                style = MaterialTheme.typography.titleMedium,
                                color = FridaColors.TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = if (avoidRootDetection) "Enabled (default)" else "Disabled",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (avoidRootDetection) FridaColors.Primary else FridaColors.TextMuted,
                            )
                        }
                        Switch(
                            checked = avoidRootDetection,
                            onCheckedChange = { vm.setAvoidRootDetection(it) },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = FridaColors.Background,
                                checkedTrackColor = FridaColors.Primary,
                                uncheckedThumbColor = FridaColors.TextMuted,
                                uncheckedTrackColor = FridaColors.SurfaceElevated,
                            ),
                        )
                    }

                    Text(
                        text = "Apply anti-detection hooks inside the traced process (hide su/root paths, spoof Build and system properties, filter root-manager packages, mask /proc maps/mounts and Frida artifacts, and intercept shell probes). Applies to new trace sessions; toggling mid-session takes effect on the next session.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextMuted,
                    )

                    Surface(
                        color = FridaColors.SurfaceElevated,
                        shape = RoundedCornerShape(8.dp),
                        border = BorderStroke(1.dp, FridaColors.Warning.copy(alpha = 0.45f)),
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
                                imageVector = Icons.Default.Warning,
                                contentDescription = "Out of scope notice",
                                tint = FridaColors.Warning,
                                modifier = Modifier
                                    .padding(top = 1.dp)
                                    .size(16.dp),
                            )
                            Text(
                                text = "Out of scope: Play Integrity / hardware key attestation and kernel-level detection (custom kernels, SUSFS) cannot be bypassed from userspace hooks. Apps requiring strong integrity may still refuse to run. Observed probes are still recorded verbatim in Detections.",
                                style = MaterialTheme.typography.bodySmall,
                                color = FridaColors.TextPrimary,
                            )
                        }
                    }
                }
            }

            // Capture network bodies toggle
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
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(
                            modifier = Modifier
                                .weight(1f)
                                .padding(end = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(2.dp),
                        ) {
                            Text(
                                text = "Capture network bodies",
                                style = MaterialTheme.typography.titleMedium,
                                color = FridaColors.TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = if (captureNetworkBodies) "Enabled (default)" else "Disabled (headers & URLs only)",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (captureNetworkBodies) FridaColors.Primary else FridaColors.TextMuted,
                            )
                        }
                        Switch(
                            checked = captureNetworkBodies,
                            onCheckedChange = { vm.setCaptureNetworkBodies(it) },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = FridaColors.Background,
                                checkedTrackColor = FridaColors.Primary,
                                uncheckedThumbColor = FridaColors.TextMuted,
                                uncheckedTrackColor = FridaColors.SurfaceElevated,
                            ),
                        )
                    }

                    Text(
                        text = "Capture HTTP request payloads and response bodies (4 KB inline preview; full text bodies up to 512 KB are saved in the local app database for on-demand viewing and export). Disable for very noisy apps. Applies to new trace sessions.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextMuted,
                    )
                }
            }

            // Configurable frida-server loopback port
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
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "frida-server loopback port",
                        style = MaterialTheme.typography.titleMedium,
                        color = FridaColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "Active endpoint: 127.0.0.1:$fridaPort",
                        fontFamily = FontFamily.Monospace,
                        style = MaterialTheme.typography.labelSmall,
                        color = FridaColors.Primary,
                    )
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
                                if (vm.setFridaPort(nextPort)) {
                                    scope.launch {
                                        snackbarHostState.showSnackbar("Loopback port set to 127.0.0.1:$nextPort")
                                    }
                                }
                            },
                            enabled = parsedPort != null && parsedPort != fridaPort,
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
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Always binds strictly to 127.0.0.1. Stop and start frida-server after changing the port.",
                            style = MaterialTheme.typography.bodySmall,
                            color = FridaColors.TextMuted,
                            modifier = Modifier.weight(1f),
                        )
                        if (fridaPort != AppPreferences.DEFAULT_FRIDA_PORT) {
                            TextButton(
                                onClick = {
                                    portDraft = AppPreferences.DEFAULT_FRIDA_PORT.toString()
                                    vm.setFridaPort(AppPreferences.DEFAULT_FRIDA_PORT)
                                    scope.launch {
                                        snackbarHostState.showSnackbar("Reset to default port ${AppPreferences.DEFAULT_FRIDA_PORT}")
                                    }
                                },
                            ) {
                                Text("Reset", color = FridaColors.Secondary)
                            }
                        }
                    }
                }
            }

            // Frida CodeShare scripts library link
            Surface(
                color = FridaColors.Surface,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenCodeShare),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Star,
                            contentDescription = "Frida CodeShare",
                            tint = if (enabledCodeShareCount > 0) FridaColors.Primary else FridaColors.Secondary,
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "Frida CodeShare Scripts",
                                style = MaterialTheme.typography.bodyLarge,
                                color = FridaColors.TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "$enabledCodeShareCount active · ${codeShareLibrary.size} saved · codeshare.frida.re",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (enabledCodeShareCount > 0) FridaColors.Primary else FridaColors.TextMuted,
                            )
                        }
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = "Open Frida CodeShare",
                        tint = FridaColors.TextMuted,
                    )
                }
            }

            // Application section
            Text(
                text = "APPLICATION",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = FridaColors.Secondary,
                modifier = Modifier.padding(horizontal = 2.dp, vertical = 2.dp),
            )

            Surface(
                color = FridaColors.Surface,
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = onOpenAbout),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Info,
                            contentDescription = "About FridaScope",
                            tint = FridaColors.Secondary,
                        )
                        Spacer(modifier = Modifier.width(12.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = "About ${AboutMetadata.APP_NAME}",
                                style = MaterialTheme.typography.bodyLarge,
                                color = FridaColors.TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "v${BuildConfig.VERSION_NAME} · Source & project link",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelSmall,
                                color = FridaColors.TextMuted,
                            )
                        }
                    }
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                        contentDescription = "Open About screen",
                        tint = FridaColors.TextMuted,
                    )
                }
            }
        }
    }
}
