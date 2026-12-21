package com.fridascope.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.fridascope.engine.model.SessionMetadata

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SavedSessionsSheet(
    sessions: List<SessionMetadata>,
    activeViewedSessionId: String?,
    onDismiss: () -> Unit,
    onRefresh: () -> Unit,
    onOpenSession: (String) -> Unit,
    onExportSession: (String) -> Unit,
    onReturnToLive: (() -> Unit)? = null,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = FridaColors.Surface,
        contentColor = FridaColors.TextPrimary,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text(
                        text = "Saved Sessions (${sessions.size})",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "Tap a session to inspect or export canonical JSON",
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextMuted,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (activeViewedSessionId != null && onReturnToLive != null) {
                        TextButton(onClick = onReturnToLive) {
                            Text("Live", color = FridaColors.Primary)
                        }
                    }
                    TextButton(onClick = onRefresh) {
                        Text("Refresh", color = FridaColors.Secondary)
                    }
                }
            }

            if (sessions.isEmpty()) {
                Surface(
                    color = FridaColors.Background,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "No saved sessions yet. Run and stop a trace to persist a canonical JSON report.",
                        style = MaterialTheme.typography.bodySmall,
                        color = FridaColors.TextMuted,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(360.dp),
                    contentPadding = PaddingValues(bottom = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    items(
                        items = sessions,
                        key = { it.sessionId },
                    ) { meta ->
                        val isSelected = meta.sessionId == activeViewedSessionId
                        Surface(
                            color = if (isSelected) FridaColors.SuccessSurface else FridaColors.Background,
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(
                                width = 1.dp,
                                color = if (isSelected) FridaColors.Primary else FridaColors.SurfaceBorder,
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onOpenSession(meta.sessionId) },
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(12.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(
                                    modifier = Modifier
                                        .weight(1f)
                                        .padding(end = 8.dp),
                                    verticalArrangement = Arrangement.spacedBy(3.dp),
                                ) {
                                    Text(
                                        text = meta.packageName.ifBlank { "(unknown package)" },
                                        fontFamily = FontFamily.Monospace,
                                        fontWeight = FontWeight.SemiBold,
                                        style = MaterialTheme.typography.bodyMedium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Text(
                                        text = meta.startedAt.replace('T', ' ').removeSuffix("Z"),
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = FridaColors.TextMuted,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Text(
                                            text = "${meta.eventCount} events",
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = FridaColors.Secondary,
                                        )
                                        if (meta.detectionCount > 0) {
                                            Text(
                                                text = "${meta.detectionCount} detections",
                                                fontFamily = FontFamily.Monospace,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = FridaColors.Danger,
                                                fontWeight = FontWeight.Bold,
                                            )
                                        }
                                        if (meta.droppedEvents > 0) {
                                            Text(
                                                text = "dropped=${meta.droppedEvents}",
                                                fontFamily = FontFamily.Monospace,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = FridaColors.Warning,
                                            )
                                        }
                                    }
                                }
                                OutlinedButton(
                                    onClick = { onExportSession(meta.sessionId) },
                                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                                ) {
                                    Text("Export", style = MaterialTheme.typography.labelMedium)
                                }
                            }
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(4.dp))
        }
    }
}
