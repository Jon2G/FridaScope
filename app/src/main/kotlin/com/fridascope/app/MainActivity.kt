package com.fridascope.app

import android.Manifest
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Star
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import com.fridascope.app.service.TraceForegroundService
import com.fridascope.app.ui.AboutScreen
import com.fridascope.app.ui.AppSelectorScreen
import com.fridascope.app.ui.CodeShareScreen
import com.fridascope.app.ui.EventDetailScreen
import com.fridascope.app.ui.FridaColors
import com.fridascope.app.ui.FridaScopeTheme
import com.fridascope.app.ui.LiveReportScreen
import com.fridascope.app.ui.SettingsScreen
import com.fridascope.app.ui.SslCertScreen
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile
import com.fridascope.engine.model.TraceStatus
import com.fridascope.engine.proxy.ProxyStatus
import java.util.Locale

private object Routes {
    const val APP_SELECTOR = "app_selector"
    const val LIVE_REPORT = "live_report"
    const val SSL_CERTS = "ssl_certs"
    const val EVENT_DETAIL = "event_detail"
    const val SETTINGS = "settings"
    const val ABOUT = "about"
    const val CODESHARE = "codeshare"
}

private data class ShellDestination(
    val route: String,
    val label: String,
    val icon: ImageVector,
)

private val SHELL_DESTINATIONS = listOf(
    ShellDestination(
        route = Routes.APP_SELECTOR,
        label = "Apps",
        icon = Icons.Default.Home,
    ),
    ShellDestination(
        route = Routes.LIVE_REPORT,
        label = "Trace",
        icon = Icons.Default.PlayArrow,
    ),
    ShellDestination(
        route = Routes.SSL_CERTS,
        label = "SSL",
        icon = Icons.Default.Lock,
    ),
    ShellDestination(
        route = Routes.CODESHARE,
        label = "CodeShare",
        icon = Icons.Default.Star,
    ),
    ShellDestination(
        route = Routes.SETTINGS,
        label = "Settings",
        icon = Icons.Default.Settings,
    ),
)

private val SHELL_ROUTES = SHELL_DESTINATIONS.map { it.route }.toSet()

private data class DebugAutomationRequest(
    val id: Int,
    val targetPackage: String?,
    val attachMode: String?,
    val profiles: String?,
    val autoStart: Boolean,
    val avoidRootDetectionOverride: Boolean?,
    val captureNetworkBodiesOverride: Boolean?,
    val codeShareSlugsOverride: List<String>?,
    val openSessionId: String? = null,
    val reportCategory: String? = null,
    val reportTabIndex: Int? = null,
    val detailCategory: String? = null,
    val detailApi: String? = null,
    val detailUrl: String? = null,
    val detailTabIndex: Int? = null,
)

class MainActivity : ComponentActivity() {
    private var openLiveReportSignal by mutableIntStateOf(0)
    private var openScreenSignal by mutableIntStateOf(0)
    private var externalRefreshSignal by mutableIntStateOf(0)
    private var hasStartedOnce = false
    private var pendingOpenScreenRoute by mutableStateOf<String?>(null)
    private var debugRequestCounter = 0
    private var debugAutomationRequest by mutableStateOf<DebugAutomationRequest?>(null)

    private val externalRefreshReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == FridaScopeApplication.ACTION_REFRESH_STATE) {
                externalRefreshSignal += 1
            }
        }
    }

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
                        externalRefreshSignal = externalRefreshSignal,
                        pendingOpenScreenRoute = pendingOpenScreenRoute,
                    )
                }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(FridaScopeApplication.ACTION_REFRESH_STATE)
        ContextCompat.registerReceiver(
            this,
            externalRefreshReceiver,
            filter,
            ContextCompat.RECEIVER_EXPORTED,
        )
        if (hasStartedOnce) {
            externalRefreshSignal += 1
        } else {
            hasStartedOnce = true
        }
    }

    override fun onStop() {
        runCatching { unregisterReceiver(externalRefreshReceiver) }
        super.onStop()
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
            "codeshare" -> Routes.CODESHARE
            "ssl", "ssl_certs" -> Routes.SSL_CERTS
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
        val codeShareSlugsOverride = intent.getStringExtra("codeshare_slugs")
            ?.split(',')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.takeIf { it.isNotEmpty() }

        val openSessionId = intent.getStringExtra("open_session_id")?.trim()?.takeIf { it.isNotEmpty() }
        val reportCategory = intent.getStringExtra("report_category")?.trim()?.takeIf { it.isNotEmpty() }
        val reportTabIndex = if (intent.hasExtra("report_tab")) intent.getIntExtra("report_tab", 0) else null
        val detailCategory = intent.getStringExtra("detail_category")?.trim()?.takeIf { it.isNotEmpty() }
        val detailApi = intent.getStringExtra("detail_api")?.trim()?.takeIf { it.isNotEmpty() }
        val detailUrl = intent.getStringExtra("detail_url")?.trim()?.takeIf { it.isNotEmpty() }
        val detailTabIndex = if (intent.hasExtra("detail_tab")) intent.getIntExtra("detail_tab", 0) else null

        if (!autoPkg.isNullOrBlank() ||
            !autoMode.isNullOrBlank() ||
            !autoProfiles.isNullOrBlank() ||
            codeShareSlugsOverride != null ||
            openSessionId != null ||
            reportCategory != null ||
            reportTabIndex != null ||
            detailCategory != null ||
            detailApi != null ||
            detailUrl != null ||
            detailTabIndex != null ||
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
                codeShareSlugsOverride = codeShareSlugsOverride,
                openSessionId = openSessionId,
                reportCategory = reportCategory,
                reportTabIndex = reportTabIndex,
                detailCategory = detailCategory,
                detailApi = detailApi,
                detailUrl = detailUrl,
                detailTabIndex = detailTabIndex,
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
    externalRefreshSignal: Int,
    pendingOpenScreenRoute: String?,
    vm: FridaScopeViewModel = viewModel(),
) {
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route
    val showBottomBar = currentRoute == null || currentRoute in SHELL_ROUTES

    val engineState by vm.engineState.collectAsStateWithLifecycle()
    val proxyState by vm.proxyState.collectAsStateWithLifecycle()
    val codeShareLibrary by vm.codeShareLibrary.collectAsStateWithLifecycle()
    val enabledCodeShareCount = remember(codeShareLibrary) { codeShareLibrary.count { it.enabled } }
    var debugReportTabIndex by remember { mutableIntStateOf(0) }
    var debugReportTabSignal by remember { mutableIntStateOf(0) }
    var debugDetailTabIndex by remember { mutableIntStateOf(0) }
    var debugDetailTabSignal by remember { mutableIntStateOf(0) }

    val navigateToShellTab: (String) -> Unit = { targetRoute ->
        if (navController.currentDestination?.route != targetRoute) {
            navController.navigate(targetRoute) {
                popUpTo(navController.graph.findStartDestination().id) {
                    saveState = true
                }
                launchSingleTop = true
                restoreState = true
            }
        }
    }

    LaunchedEffect(openLiveReportSignal) {
        if (openLiveReportSignal > 0) {
            navigateToShellTab(Routes.LIVE_REPORT)
        }
    }

    LaunchedEffect(externalRefreshSignal) {
        if (externalRefreshSignal > 0) {
            vm.refreshSslStatus()
            vm.checkServerHealth()
            vm.refreshSavedSessions()
            vm.refreshCodeShareLibrary()
        }
    }

    LaunchedEffect(openScreenSignal) {
        val targetRoute = pendingOpenScreenRoute
        if (openScreenSignal > 0 && targetRoute != null) {
            if (targetRoute in SHELL_ROUTES) {
                navigateToShellTab(targetRoute)
            } else if (navController.currentDestination?.route != targetRoute) {
                navController.navigate(targetRoute) {
                    launchSingleTop = true
                }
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
        if (request.openSessionId != null) {
            vm.refreshSavedSessions()
            val targetId = when (request.openSessionId) {
                "latest" -> vm.savedSessions.value.firstOrNull()?.sessionId
                "latest_fixture" -> vm.savedSessions.value
                    .firstOrNull { it.packageName == "com.fridascope.fixture" }
                    ?.sessionId
                else -> request.openSessionId
            }
            if (!targetId.isNullOrBlank()) {
                vm.openSavedSession(targetId)
                navigateToShellTab(Routes.LIVE_REPORT)
            }
        }
        if (request.reportCategory != null) {
            vm.clearCategoryFilters()
            if (!request.reportCategory.equals("all", ignoreCase = true)) {
                vm.toggleCategoryFilter(request.reportCategory)
            }
            navigateToShellTab(Routes.LIVE_REPORT)
        }
        if (request.reportTabIndex != null) {
            debugReportTabIndex = request.reportTabIndex
            debugReportTabSignal += 1
            navigateToShellTab(Routes.LIVE_REPORT)
        }
        if (request.detailCategory != null || request.detailApi != null || request.detailUrl != null || request.detailTabIndex != null) {
            val viewing = vm.viewingSavedSession.value
            val events = viewing?.events ?: vm.displayedLiveSnapshot.value.events
            val sid = viewing?.sessionId ?: vm.engineState.value.sessionId
            val match = events.firstOrNull { ev ->
                val catOk = request.detailCategory == null || ev.category.equals(request.detailCategory, ignoreCase = true)
                val apiOk = request.detailApi == null || ev.api.contains(request.detailApi, ignoreCase = true)
                val urlOk = request.detailUrl == null || (ev.args["url"]?.contains(request.detailUrl, ignoreCase = true) == true)
                catOk && apiOk && urlOk
            }
            if (match != null) {
                vm.openEventDetail(sid, match)
                debugDetailTabIndex = request.detailTabIndex ?: 0
                debugDetailTabSignal += 1
                if (navController.currentDestination?.route != Routes.EVENT_DETAIL) {
                    navController.navigate(Routes.EVENT_DETAIL) {
                        launchSingleTop = true
                    }
                }
            } else if (request.detailTabIndex != null && navController.currentDestination?.route == Routes.EVENT_DETAIL) {
                debugDetailTabIndex = request.detailTabIndex
                debugDetailTabSignal += 1
            }
        }
        if (request.autoStart) {
            navigateToShellTab(Routes.LIVE_REPORT)
            vm.startTrace(
                avoidRootDetectionOverride = request.avoidRootDetectionOverride,
                captureNetworkBodiesOverride = request.captureNetworkBodiesOverride,
                codeShareSlugsOverride = request.codeShareSlugsOverride,
            )
        }
    }

    Scaffold(
        containerColor = FridaColors.Background,
        contentWindowInsets = WindowInsets(0, 0, 0, 0),
        modifier = Modifier
            .fillMaxSize()
            .safeDrawingPadding(),
        bottomBar = {
            if (showBottomBar) {
                FridaScopeBottomBar(
                    currentRoute = currentRoute,
                    traceStatus = engineState.status,
                    proxyRunning = proxyState.status == ProxyStatus.RUNNING,
                    enabledCodeShareCount = enabledCodeShareCount,
                    onSelectRoute = navigateToShellTab,
                )
            }
        },
    ) { innerPadding ->
        NavHost(
            navController = navController,
            startDestination = Routes.APP_SELECTOR,
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            composable(Routes.APP_SELECTOR) {
                AppSelectorScreen(
                    vm = vm,
                    onOpenLiveReport = { navigateToShellTab(Routes.LIVE_REPORT) },
                    onOpenCodeShare = { navigateToShellTab(Routes.CODESHARE) },
                )
            }
            composable(Routes.LIVE_REPORT) {
                LiveReportScreen(
                    vm = vm,
                    onOpenCodeShare = { navigateToShellTab(Routes.CODESHARE) },
                    onOpenEventDetail = { sessionId, event ->
                        vm.openEventDetail(sessionId, event)
                        navController.navigate(Routes.EVENT_DETAIL) {
                            launchSingleTop = true
                        }
                    },
                    debugReportTabIndex = debugReportTabIndex,
                    debugReportTabSignal = debugReportTabSignal,
                )
            }
            composable(Routes.SSL_CERTS) {
                SslCertScreen(vm = vm)
            }
            composable(Routes.EVENT_DETAIL) {
                EventDetailScreen(
                    vm = vm,
                    onBack = {
                        vm.closeEventDetail()
                        navController.popBackStack()
                    },
                    debugDetailTabIndex = debugDetailTabIndex,
                    debugDetailTabSignal = debugDetailTabSignal,
                )
            }
            composable(Routes.SETTINGS) {
                SettingsScreen(
                    vm = vm,
                    onOpenAbout = {
                        navController.navigate(Routes.ABOUT) {
                            launchSingleTop = true
                        }
                    },
                    onOpenCodeShare = { navigateToShellTab(Routes.CODESHARE) },
                )
            }
            composable(Routes.CODESHARE) {
                CodeShareScreen(vm = vm)
            }
            composable(Routes.ABOUT) {
                AboutScreen(
                    onBack = { navController.popBackStack() },
                )
            }
        }
    }
}

@Composable
private fun FridaScopeBottomBar(
    currentRoute: String?,
    traceStatus: TraceStatus,
    proxyRunning: Boolean,
    enabledCodeShareCount: Int,
    onSelectRoute: (String) -> Unit,
) {
    Column {
        HorizontalDivider(
            thickness = 1.dp,
            color = FridaColors.SurfaceBorder,
        )
        NavigationBar(
            containerColor = FridaColors.Surface,
            tonalElevation = 0.dp,
            windowInsets = WindowInsets(0, 0, 0, 0),
        ) {
            SHELL_DESTINATIONS.forEach { dest ->
                val selected = currentRoute == dest.route
                NavigationBarItem(
                    selected = selected,
                    onClick = { onSelectRoute(dest.route) },
                    icon = {
                        when (dest.route) {
                            Routes.LIVE_REPORT -> {
                                val badgeColor = when (traceStatus) {
                                    TraceStatus.RUNNING -> FridaColors.Primary
                                    TraceStatus.CONNECTING -> FridaColors.Warning
                                    TraceStatus.ERROR -> FridaColors.Danger
                                    else -> null
                                }
                                if (badgeColor != null) {
                                    BadgedBox(
                                        badge = {
                                            Badge(
                                                containerColor = badgeColor,
                                                modifier = Modifier.size(8.dp),
                                            )
                                        },
                                    ) {
                                        Icon(
                                            imageVector = dest.icon,
                                            contentDescription = dest.label,
                                        )
                                    }
                                } else {
                                    Icon(
                                        imageVector = dest.icon,
                                        contentDescription = dest.label,
                                    )
                                }
                            }
                            Routes.SSL_CERTS -> {
                                if (proxyRunning) {
                                    BadgedBox(
                                        badge = {
                                            Badge(
                                                containerColor = FridaColors.Primary,
                                                modifier = Modifier.size(8.dp),
                                            )
                                        },
                                    ) {
                                        Icon(
                                            imageVector = dest.icon,
                                            contentDescription = dest.label,
                                        )
                                    }
                                } else {
                                    Icon(
                                        imageVector = dest.icon,
                                        contentDescription = dest.label,
                                    )
                                }
                            }
                            Routes.CODESHARE -> {
                                if (enabledCodeShareCount > 0) {
                                    BadgedBox(
                                        badge = {
                                            Badge(
                                                containerColor = FridaColors.Primary,
                                                contentColor = FridaColors.Background,
                                            ) {
                                                Text(
                                                    text = enabledCodeShareCount.toString(),
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontWeight = FontWeight.Bold,
                                                )
                                            }
                                        },
                                    ) {
                                        Icon(
                                            imageVector = dest.icon,
                                            contentDescription = dest.label,
                                        )
                                    }
                                } else {
                                    Icon(
                                        imageVector = dest.icon,
                                        contentDescription = dest.label,
                                    )
                                }
                            }
                            else -> {
                                Icon(
                                    imageVector = dest.icon,
                                    contentDescription = dest.label,
                                )
                            }
                        }
                    },
                    label = {
                        Text(
                            text = dest.label,
                            style = MaterialTheme.typography.labelSmall,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                            maxLines = 1,
                        )
                    },
                    colors = NavigationBarItemDefaults.colors(
                        selectedIconColor = FridaColors.Primary,
                        selectedTextColor = FridaColors.Primary,
                        indicatorColor = FridaColors.Primary.copy(alpha = 0.16f),
                        unselectedIconColor = FridaColors.TextMuted,
                        unselectedTextColor = FridaColors.TextMuted,
                    ),
                )
            }
        }
    }
}
