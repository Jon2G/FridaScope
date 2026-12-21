package com.fridascope.app

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import com.fridascope.app.ui.AppSelectorScreen
import com.fridascope.app.ui.FridaScopeTheme
import com.fridascope.app.ui.LiveReportScreen
import com.fridascope.engine.model.AttachMode
import com.fridascope.engine.model.HookProfile

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val allowIntentAutomation = BuildConfig.DEBUG
        val autoPkg = if (allowIntentAutomation) intent?.getStringExtra("target_package") else null
        val autoMode = if (allowIntentAutomation) intent?.getStringExtra("attach_mode") else null
        val autoProfiles = if (allowIntentAutomation) intent?.getStringExtra("profiles") else null
        val autoStart = allowIntentAutomation && (intent?.getBooleanExtra("auto_start", false) ?: false)

        setContent {
            FridaScopeTheme {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background,
                ) {
                    FridaScopeApp(
                        initialPackage = autoPkg,
                        initialMode = autoMode,
                        initialProfiles = autoProfiles,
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
    initialProfiles: String?,
    autoStart: Boolean,
    vm: FridaScopeViewModel = viewModel(),
) {
    val navController = rememberNavController()

    LaunchedEffect(initialPackage, initialMode, initialProfiles, autoStart) {
        if (!initialPackage.isNullOrBlank()) {
            vm.selectPackage(initialPackage)
        }
        if (initialMode.equals("attach", ignoreCase = true)) {
            vm.selectAttachMode(AttachMode.ATTACH)
        } else if (initialMode.equals("spawn", ignoreCase = true)) {
            vm.selectAttachMode(AttachMode.SPAWN)
        }
        if (!initialProfiles.isNullOrBlank()) {
            val parsed = runCatching { HookProfile.parseCsv(initialProfiles) }.getOrNull()
            if (!parsed.isNullOrEmpty()) {
                vm.selectProfiles(parsed)
            }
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
            AppSelectorScreen(
                vm = vm,
                onOpenLiveReport = { navController.navigate("live_report") },
            )
        }
        composable("live_report") {
            LiveReportScreen(
                vm = vm,
                onBack = { navController.popBackStack() },
            )
        }
    }
}
