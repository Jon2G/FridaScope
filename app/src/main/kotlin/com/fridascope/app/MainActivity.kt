package com.fridascope.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.TraceStatus

private val FridaDarkColors = darkColorScheme(
    primary = Color(0xFF00E676),
    secondary = Color(0xFF00E5FF),
    background = Color(0xFF0B0F14),
    surface = Color(0xFF131A22),
    onPrimary = Color(0xFF04140B),
    onBackground = Color(0xFFE6EDF3),
    onSurface = Color(0xFFE6EDF3),
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val allowIntentAutomation = BuildConfig.DEBUG
        val autoPkg = if (allowIntentAutomation) intent?.getStringExtra("target_package") else null
        val autoMode = if (allowIntentAutomation) intent?.getStringExtra("attach_mode") else null
        val autoStart = allowIntentAutomation && (intent?.getBooleanExtra("auto_start", false) ?: false)

        setContent {
            MaterialTheme(colorScheme = FridaDarkColors) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    FridaScopeApp(
                        initialPackage = autoPkg,
                        initialMode = autoMode,
                        autoStart = autoStart,
                    )
                }
            }
        }
    }
}

@Composable
private fun FridaScopeApp(
    initialPackage: String?,
    initialMode: String?,
    autoStart: Boolean,
    vm: FridaScopeViewModel = viewModel(),
) {
    val navController = rememberNavController()

    LaunchedEffect(initialPackage, initialMode, autoStart) {
        if (!initialPackage.isNullOrBlank()) {
            vm.selectPackage(initialPackage)
        }
        if (initialMode.equals("attach", ignoreCase = true)) {
            vm.selectAttachMode(AttachMode.ATTACH)
        } else if (initialMode.equals("spawn", ignoreCase = true)) {
            vm.selectAttachMode(AttachMode.SPAWN)
        }
        if (autoStart) {
            navController.navigate("live_report")
            vm.startTrace()
        }
    }

    NavHost(
        navController = navController,
        startDestination = "app_selector",
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding(),
    ) {
        composable("app_selector") {
            AppSelectorPlaceholderScreen(
                vm = vm,
                onOpenLiveReport = { navController.navigate("live_report") },
            )
        }
        composable("live_report") {
            LiveReportStubScreen(
                vm = vm,
                onBack = { navController.popBackStack() },
            )
        }
    }
}

@Composable
private fun AppSelectorPlaceholderScreen(
    vm: FridaScopeViewModel,
    onOpenLiveReport: () -> Unit,
) {
    val selectedPackage by vm.selectedPackage.collectAsStateWithLifecycle()
    val selectedMode by vm.selectedMode.collectAsStateWithLifecycle()
    val serverStatus by vm.serverStatus.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "FridaScope",
            style = MaterialTheme.typography.headlineMedium,
            color = MaterialTheme.colorScheme.primary,
            fontWeight = FontWeight.Bold,
        )
        Text(
            text = "Phase 1 Shell — App Selector Placeholder",
            style = MaterialTheme.typography.bodyMedium,
            color = Color(0xFF9FB0C3),
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("frida-server (127.0.0.1:27042)", fontWeight = FontWeight.SemiBold)
                Text(serverStatus, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
                OutlinedButton(onClick = { vm.checkServerHealth() }) {
                    Text("Check frida-server")
                }
            }
        }

        OutlinedTextField(
            value = selectedPackage,
            onValueChange = { vm.selectPackage(it) },
            label = { Text("Target Package Name") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = selectedMode == AttachMode.SPAWN,
                onClick = { vm.selectAttachMode(AttachMode.SPAWN) },
                label = { Text("Spawn") },
            )
            FilterChip(
                selected = selectedMode == AttachMode.ATTACH,
                onClick = { vm.selectAttachMode(AttachMode.ATTACH) },
                label = { Text("Attach") },
            )
        }

        Button(
            onClick = onOpenLiveReport,
            enabled = selectedPackage.isNotBlank(),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Open Live Report")
        }
    }
}

@Composable
private fun LiveReportStubScreen(
    vm: FridaScopeViewModel,
    onBack: () -> Unit,
) {
    val state by vm.engineState.collectAsStateWithLifecycle()
    val selectedPackage by vm.selectedPackage.collectAsStateWithLifecycle()
    val selectedMode by vm.selectedMode.collectAsStateWithLifecycle()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            OutlinedButton(onClick = onBack) {
                Text("Apps")
            }
            Text(
                text = "Status: ${state.status.name}",
                color = when (state.status) {
                    TraceStatus.RUNNING -> MaterialTheme.colorScheme.primary
                    TraceStatus.ERROR -> Color(0xFFFF5252)
                    else -> Color(0xFF9FB0C3)
                },
                fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(top = 10.dp),
            )
        }

        Text(
            text = "$selectedPackage (${selectedMode.name.lowercase()})",
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.titleMedium,
        )

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            Button(
                onClick = { vm.startTrace() },
                enabled = state.status != TraceStatus.RUNNING && state.status != TraceStatus.CONNECTING,
                modifier = Modifier.weight(1f),
            ) {
                Text("Start Trace")
            }
            Button(
                onClick = { vm.stopTrace() },
                enabled = state.status == TraceStatus.RUNNING || state.status == TraceStatus.CONNECTING,
                colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFD32F2F), contentColor = Color.White),
                modifier = Modifier.weight(1f),
            ) {
                Text("Stop Trace")
            }
        }

        state.lastError?.let { err ->
            Text(
                text = "Error: $err",
                color = Color(0xFFFF8A80),
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
            )
        }

        if (state.detections.isNotEmpty()) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF2B1B1B)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(10.dp)) {
                    Text(
                        text = "Detections / Detach Signals (${state.detections.size})",
                        color = Color(0xFFFF8A80),
                        fontWeight = FontWeight.Bold,
                    )
                    state.detections.forEach { d ->
                        Text(
                            text = "[${d.t}s] ${d.kind}: ${d.signal} ${d.detail}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }
            }
        }

        Text(
            text = "Aggregated Events (${state.events.size} unique | dropped=${state.droppedEvents})",
            style = MaterialTheme.typography.titleSmall,
            color = MaterialTheme.colorScheme.secondary,
        )

        LazyColumn(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            itemsIndexed(
                items = state.events,
                key = { idx, ev -> "$idx:${ev.category}:${ev.api}:${ev.t}" },
            ) { _, ev ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.padding(10.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "[${ev.category}] ${ev.api}",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Text(
                                text = "x${ev.count}",
                                fontFamily = FontFamily.Monospace,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.secondary,
                            )
                        }
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "t=${ev.t}s | ${ev.args}",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier
                                .background(Color(0xFF0E141B))
                                .padding(6.dp)
                                .fillMaxWidth(),
                        )
                    }
                }
            }
        }
    }
}
