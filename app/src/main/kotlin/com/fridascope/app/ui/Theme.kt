package com.fridascope.app.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import java.util.Locale

object FridaColors {
    val Background = Color(0xFF0B0F14)
    val Surface = Color(0xFF131A22)
    val SurfaceElevated = Color(0xFF1A232E)
    val SurfaceBorder = Color(0xFF243140)
    val Primary = Color(0xFF00E676)
    val Secondary = Color(0xFF00E5FF)
    val TextPrimary = Color(0xFFE6EDF3)
    val TextMuted = Color(0xFF8B9DB0)
    val Warning = Color(0xFFFFB74D)
    val Danger = Color(0xFFFF5252)
    val DangerSurface = Color(0xFF2B1418)
    val DangerBorder = Color(0xFF7A2730)
    val SuccessSurface = Color(0xFF10241A)
    val PausedSurface = Color(0xFF292112)
}

private val FridaDarkColorScheme = darkColorScheme(
    primary = FridaColors.Primary,
    secondary = FridaColors.Secondary,
    background = FridaColors.Background,
    surface = FridaColors.Surface,
    surfaceVariant = FridaColors.SurfaceElevated,
    onPrimary = Color(0xFF04140B),
    onSecondary = Color(0xFF02161A),
    onBackground = FridaColors.TextPrimary,
    onSurface = FridaColors.TextPrimary,
    onSurfaceVariant = FridaColors.TextMuted,
    error = FridaColors.Danger,
)

@Composable
fun FridaScopeTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = FridaDarkColorScheme,
        content = content,
    )
}

fun categoryAccentColor(category: String): Color = when (category.lowercase(Locale.US)) {
    "network" -> Color(0xFF00E5FF)
    "file" -> Color(0xFF00E676)
    "crypto" -> Color(0xFFFFB74D)
    "ipc" -> Color(0xFFCE93D8)
    "location" -> Color(0xFFFF8A65)
    "lifecycle" -> Color(0xFF64B5F6)
    "codeshare" -> Color(0xFF80CBC4)
    else -> FridaColors.TextMuted
}
