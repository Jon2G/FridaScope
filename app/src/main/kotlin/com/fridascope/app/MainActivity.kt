package com.fridascope.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.fridascope.app.service.TraceForegroundService
import com.fridascope.app.ui.AboutScreen
import com.fridascope.app.ui.AppSelectorScreen
import com.fridascope.app.ui.EventDetailScreen
import com.fridascope.app.ui.FridaScopeTheme
import com.fridascope.app.ui.LiveReportScreen
import com.fridascope.app.ui.SettingsScreen
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import java.util.Locale

private object Routes {
    const val APP_SELECTOR = "app_selector"
    const val LIVE_REPORT = "live_report"
    const val EVENT_DETAIL = "event_detail"
    const val SETTINGS = "settings"
    const val ABOUT = "about"
}

private data class DebugAutomationRequest(
    val id: Int,
    val targetPackage: String?,
    val attachMode: String?,
    val profiles: String?,
    val autoStart: Boolean,
    val avoidRootDetectionOverride: Boolean?,
    val captureNetworkBodiesOverride: Boolean?,
)

class MainActivity : ComponentActivity() {
    private var openLiveReportSignal by mutableIntStateOf(0)
    private var openScreenSignal by mutableIntStateOf(0)
    private var pendingOpenScreenRoute by mutableStateOf<String?>(null)
    private var debugRequestCounter = 0
    private var debugAutomationRequest by mutableStateOf<DebugAutomationRequest?>(null)

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        // Non-blocking: foreground tracing continues even if notification display is denied.
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        requestNotificationsPermissionIfNeeded()
        handleLaunchIntent(intent)

        setContent {
            FridaScopeTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    FridaScopeApp(
                        debugAutomationRequest = debugAutomationRequest,
                        openLiveReportSignal = openLiveReportSignal,
                        openScreenSignal = openScreenSignal,
                        pendingOpenScreenRoute = pendingOpenScreenRoute,
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleLaunchIntent(intent)
    }

    private fun handleLaunchIntent(intent: Intent?) {
        if (intent == null) return

        if (intent.getBooleanExtra(TraceForegroundService.EXTRA_OPEN_LIVE_REPORT, false)) {
            openLiveReportSignal += 1
        }

        if (!BuildConfig.DEBUG) return

        val requestedScreen = intent.getStringExtra("open_screen")
            ?.trim()
            ?.lowercase(Locale.US)
        val resolvedRoute = when (requestedScreen) {
            "settings" -> Routes.SETTINGS
            "about" -> Routes.ABOUT
            "live_report" -> Routes.LIVE_REPORT
            "app_selector" -> Routes.APP_SELECTOR
            else -> null
        }
        if (resolvedRoute != null) {
            pendingOpenScreenRoute = resolvedRoute
            openScreenSignal += 1
        }

        val autoPkg = intent.getStringExtra("target_package")
        val autoMode = intent.getStringExtra("attach_mode")
        val autoProfiles = intent.getStringExtra("profiles")
        val autoStart = intent.getBooleanExtra("auto_start", false)
        val avoidOverride = if (intent.hasExtra("avoid_root_detection")) {
            intent.getBooleanExtra("avoid_root_detection", true)
        } else {
            null
        }
        val captureBodiesOverride = if (intent.hasExtra("capture_network_bodies")) {
            intent.getBooleanExtra("capture_network_bodies", true)
        } else {
            null
        }

        if (!autoPkg.isNullOrBlank() ||
            !autoMode.isNullOrBlank() ||
            !autoProfiles.isNullOrBlank() ||
            autoStart
        ) {
            debugRequestCounter += 1
            debugAutomationRequest = DebugAutomationRequest(
                id = debugRequestCounter,
                targetPackage = autoPkg,
                attachMode = autoMode,
                profiles = autoProfiles,
                autoStart = autoStart,
                avoidRootDetectionOverride = avoidOverride,
                captureNetworkBodiesOverride = captureBodiesOverride,
            )
        }
    }

    private fun requestNotificationsPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return
        val granted = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}

@Composable
private fun FridaScopeApp(
    debugAutomationRequest: DebugAutomationRequest?,
    openLiveReportSignal: Int,
    openScreenSignal: Int,
    pendingOpenScreenRoute: String?,
    vm: FridaScopeViewModel = viewModel(),
) {
    val navController = rememberNavController()

    LaunchedEffect(openLiveReportSignal) {
        if (openLiveReportSignal > 0 && navController.currentDestination?.route != Routes.LIVE_REPORT) {
            navController.navigate(Routes.LIVE_REPORT) {
                launchSingleTop = true
            }
        }
    }

    LaunchedEffect(openScreenSignal) {
        val targetRoute = pendingOpenScreenRoute
        if (openScreenSignal > 0 &&
            targetRoute != null &&
            navController.currentDestination?.route != targetRoute
        ) {
            navController.navigate(targetRoute) {
                launchSingleTop = true
            }
        }
    }

    LaunchedEffect(debugAutomationRequest?.id) {
        val request = debugAutomationRequest ?: return@LaunchedEffect
        if (!request.targetPackage.isNullOrBlank()) {
            vm.selectPackage(request.targetPackage)
        }
        if (request.attachMode.equals("attach", ignoreCase = true)) {
            vm.selectAttachMode(AttachMode.ATTACH)
        } else if (request.attachMode.equals("spawn", ignoreCase = true)) {
            vm.selectAttachMode(AttachMode.SPAWN)
        }
        if (!request.profiles.isNullOrBlank()) {
            val parsed = runCatching { HookProfile.parseCsv(request.profiles) }.getOrNull()
            if (!parsed.isNullOrEmpty()) {
                vm.selectProfiles(parsed)
            }
        }
        if (request.autoStart) {
            navController.navigate(Routes.LIVE_REPORT) {
                launchSingleTop = true
            }
            vm.startTrace(
                avoidRootDetectionOverride = request.avoidRootDetectionOverride,
                captureNetworkBodiesOverride = request.captureNetworkBodiesOverride,
            )
        }
    }

    NavHost(
        navController = navController,
        startDestination = Routes.APP_SELECTOR,
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding(),
    ) {
        composable(Routes.APP_SELECTOR) {
            AppSelectorScreen(
                vm = vm,
                onOpenLiveReport = {
                    navController.navigate(Routes.LIVE_REPORT) {
                        launchSingleTop = true
                    }
                },
                onOpenSettings = {
                    navController.navigate(Routes.SETTINGS) {
                        launchSingleTop = true
                    }
                },
            )
        }
        composable(Routes.LIVE_REPORT) {
            LiveReportScreen(
                vm = vm,
                onBack = { navController.popBackStack() },
                onOpenSettings = {
                    navController.navigate(Routes.SETTINGS) {
                        launchSingleTop = true
                    }
                },
                onOpenEventDetail = { sessionId, event ->
                    vm.openEventDetail(sessionId, event)
                    navController.navigate(Routes.EVENT_DETAIL) {
                        launchSingleTop = true
                    }
                },
            )
        }
        composable(Routes.EVENT_DETAIL) {
            EventDetailScreen(
                vm = vm,
                onBack = {
                    vm.closeEventDetail()
                    navController.popBackStack()
                },
            )
        }
        composable(Routes.SETTINGS) {
            SettingsScreen(
                vm = vm,
                onBack = { navController.popBackStack() },
                onOpenAbout = {
                    navController.navigate(Routes.ABOUT) {
                        launchSingleTop = true
                    }
                },
            )
        }
        composable(Routes.ABOUT) {
            AboutScreen(
                onBack = { navController.popBackStack() },
            )
        }
    }
}
