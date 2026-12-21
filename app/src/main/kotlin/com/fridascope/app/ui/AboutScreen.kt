package com.fridascope.app.ui

import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.KeyboardArrowRight
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.fridascope.app.BuildConfig
import kotlinx.coroutines.launch

object AboutMetadata {
    const val APP_NAME = "FridaScope"
    const val GITHUB_URL = "https://github.com/Jon2G/FridaScope"
    const val DESCRIPTION =
        "On-device Android API tracer powered by Frida 17. Watch Java and native APIs live with mandatory secret redaction and canonical JSON reports."

    fun formatVersion(versionName: String, versionCode: Int): String =
        "Version $versionName ($versionCode)"

    fun noBrowserFallbackMessage(url: String = GITHUB_URL): String =
        "No browser available to open $url"
}

@Composable
fun AboutScreen(
    onBack: () -> Unit,
) {
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()

    val openGitHub: () -> Unit = {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(AboutMetadata.GITHUB_URL)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        val opened = runCatching {
            context.startActivity(intent)
            true
        }.getOrDefault(false)
        if (!opened) {
            scope.launch {
                snackbarHostState.showSnackbar(AboutMetadata.noBrowserFallbackMessage())
            }
        }
    }

    Scaffold(
        containerColor = FridaColors.Background,
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 14.dp, vertical = 10.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            // Top Bar: Back + Title
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onBack,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                        contentDescription = "Back",
                    )
                    Text("Back", style = MaterialTheme.typography.labelMedium)
                }
                Text(
                    text = "About",
                    style = MaterialTheme.typography.headlineSmall,
                    color = FridaColors.TextPrimary,
                    fontWeight = FontWeight.Bold,
                )
            }

            // Brand + Version + Description card
            Surface(
                color = FridaColors.Surface,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, FridaColors.SurfaceBorder),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(52.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(FridaColors.SuccessSurface),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = "FS",
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.titleLarge,
                                fontWeight = FontWeight.Bold,
                                color = FridaColors.Primary,
                            )
                        }
                        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = AboutMetadata.APP_NAME,
                                style = MaterialTheme.typography.headlineSmall,
                                color = FridaColors.Primary,
                                fontWeight = FontWeight.Bold,
                            )
                            Text(
                                text = AboutMetadata.formatVersion(
                                    BuildConfig.VERSION_NAME,
                                    BuildConfig.VERSION_CODE,
                                ),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.labelMedium,
                                color = FridaColors.Secondary,
                            )
                        }
                    }

                    Text(
                        text = AboutMetadata.DESCRIPTION,
                        style = MaterialTheme.typography.bodyMedium,
                        color = FridaColors.TextPrimary,
                    )
                }
            }

            // GitHub Project card
            Text(
                text = "PROJECT",
                style = MaterialTheme.typography.labelSmall,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Bold,
                color = FridaColors.Secondary,
                modifier = Modifier.padding(horizontal = 2.dp),
            )

            Surface(
                color = FridaColors.Surface,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, FridaColors.Primary.copy(alpha = 0.4f)),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(onClick = openGitHub),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(
                            modifier = Modifier.weight(1f),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            Text(
                                text = "GitHub Repository",
                                style = MaterialTheme.typography.titleMedium,
                                color = FridaColors.TextPrimary,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = AboutMetadata.GITHUB_URL,
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall,
                                color = FridaColors.Secondary,
                            )
                        }
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.KeyboardArrowRight,
                            contentDescription = "Open GitHub repository",
                            tint = FridaColors.Primary,
                        )
                    }

                    Spacer(modifier = Modifier.height(2.dp))

                    Button(
                        onClick = openGitHub,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Open on GitHub")
                    }
                }
            }
        }
    }
}
