package com.fridascope.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import com.fridascope.app.FridaScopeApplication
import com.fridascope.app.MainActivity
import com.fridascope.app.R
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.TraceStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Foreground service keeping standalone rooted traces resilient across app switching,
 * screen lock, and Doze, while exposing live status and a direct Stop action.
 */
class TraceForegroundService : Service() {

    companion object {
        const val CHANNEL_ID = "fridascope_trace"
        const val NOTIFICATION_ID = 27042

        const val ACTION_START = "com.fridascope.app.action.START_TRACE_SERVICE"
        const val ACTION_STOP = "com.fridascope.app.action.STOP_TRACE_SERVICE"
        const val EXTRA_PACKAGE_NAME = "extra_package_name"
        const val EXTRA_OPEN_LIVE_REPORT = "extra_open_live_report"

        private const val TAG = "TraceForegroundService"
        private const val CONTENT_REQUEST_CODE = 1001
        private const val STOP_REQUEST_CODE = 1002
        private const val START_GRACE_WINDOW_MS = 3_500L
        private const val MIN_NOTIFY_INTERVAL_MS = 500L

        fun start(context: Context, packageName: String) {
            val intent = Intent(context, TraceForegroundService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_PACKAGE_NAME, packageName)
            }
            runCatching {
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, TraceForegroundService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching {
                context.startService(intent)
            }
        }
    }

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val stopInFlight = AtomicBoolean(false)

    private var monitorJob: Job? = null
    private var stopJob: Job? = null
    private var fallbackPackageName: String = ""
    private var traceStartedAtElapsedMs: Long = 0L
    private var activeSessionId: String? = null
    private var hasObservedActiveState: Boolean = false
    private var startGraceDeadlineMs: Long = 0L

    private val app: FridaScopeApplication
        get() = application as FridaScopeApplication

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                handleStopAction()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                val pkg = intent?.getStringExtra(EXTRA_PACKAGE_NAME).orEmpty()
                handleStartAction(pkg)
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        monitorJob?.cancel()
        monitorJob = null
        stopJob?.cancel()
        stopJob = null
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun handleStartAction(requestedPackage: String) {
        stopInFlight.set(false)
        stopJob?.cancel()
        stopJob = null
        if (requestedPackage.isNotBlank()) {
            fallbackPackageName = requestedPackage
        }

        val engine = app.traceEngine
        val nowMs = SystemClock.elapsedRealtime()
        val initialSnapshot = engine.state.value
        val isAlreadyActive = initialSnapshot.status == TraceStatus.CONNECTING ||
            initialSnapshot.status == TraceStatus.RUNNING

        if (traceStartedAtElapsedMs == 0L || initialSnapshot.sessionId != activeSessionId) {
            traceStartedAtElapsedMs = nowMs
            activeSessionId = initialSnapshot.sessionId
        }
        hasObservedActiveState = isAlreadyActive
        startGraceDeadlineMs = nowMs + START_GRACE_WINDOW_MS

        promoteToForeground(buildNotification(initialSnapshot, elapsedSeconds = elapsedSecondsNow()))
        startMonitoringEngine()
    }

    private fun handleStopAction() {
        if (!stopInFlight.compareAndSet(false, true)) {
            return
        }
        monitorJob?.cancel()
        monitorJob = null

        val engine = app.traceEngine
        val logger = app.logger
        val stoppingNotification = buildNotification(
            snapshot = engine.state.value,
            elapsedSeconds = elapsedSecondsNow(),
            stoppingNow = true,
        )
        notifySilently(stoppingNotification)

        stopJob?.cancel()
        stopJob = serviceScope.launch {
            withContext(Dispatchers.IO) {
                runCatching { engine.stopTrace() }
                    .onFailure { err ->
                        logger.warn(TAG, "Stop action teardown error: ${err.message ?: err.javaClass.simpleName}")
                    }
            }
            val currentStatus = engine.state.value.status
            if (stopInFlight.get() &&
                currentStatus != TraceStatus.CONNECTING &&
                currentStatus != TraceStatus.RUNNING
            ) {
                stopForegroundAndSelf()
            }
        }
    }

    private fun startMonitoringEngine() {
        monitorJob?.cancel()
        val engine = app.traceEngine
        val ticker = flow {
            while (true) {
                emit(SystemClock.elapsedRealtime())
                delay(1_000L)
            }
        }

        monitorJob = serviceScope.launch {
            var lastNotifyMs = 0L
            var lastStatus: TraceStatus? = null
            var lastRenderedSecond = -1L
            var lastDetectionCount = -1
            var lastPackage = ""

            combine(engine.state, ticker) { snapshot, nowMs ->
                snapshot to nowMs
            }.collect { (snapshot, nowMs) ->
                if (stopInFlight.get()) return@collect

                when (snapshot.status) {
                    TraceStatus.CONNECTING, TraceStatus.RUNNING -> {
                        hasObservedActiveState = true
                        if (snapshot.sessionId != null && snapshot.sessionId != activeSessionId) {
                            activeSessionId = snapshot.sessionId
                            traceStartedAtElapsedMs = nowMs
                        }
                        if (snapshot.packageName.isNotBlank()) {
                            fallbackPackageName = snapshot.packageName
                        }

                        val elapsedSec = ((nowMs - traceStartedAtElapsedMs).coerceAtLeast(0L)) / 1_000L
                        val detCount = snapshot.detections.size
                        val shouldNotify = snapshot.status != lastStatus ||
                            elapsedSec != lastRenderedSecond ||
                            detCount != lastDetectionCount ||
                            snapshot.packageName != lastPackage ||
                            (nowMs - lastNotifyMs) >= MIN_NOTIFY_INTERVAL_MS

                        if (shouldNotify) {
                            notifySilently(buildNotification(snapshot, elapsedSeconds = elapsedSec))
                            lastNotifyMs = nowMs
                            lastStatus = snapshot.status
                            lastRenderedSecond = elapsedSec
                            lastDetectionCount = detCount
                            lastPackage = snapshot.packageName
                        }
                    }

                    TraceStatus.STOPPED, TraceStatus.ERROR, TraceStatus.IDLE -> {
                        if (hasObservedActiveState || nowMs >= startGraceDeadlineMs) {
                            stopForegroundAndSelf()
                        }
                    }
                }
            }
        }
    }

    private fun promoteToForeground(notification: Notification) {
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
        } else {
            0
        }
        ServiceCompat.startForeground(this, NOTIFICATION_ID, notification, fgsType)
    }

    private fun stopForegroundAndSelf() {
        monitorJob?.cancel()
        monitorJob = null
        runCatching {
            ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        }
        stopSelf()
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val existing = manager.getNotificationChannel(CHANNEL_ID)
        if (existing != null) return

        val channel = NotificationChannel(
            CHANNEL_ID,
            "Active API Trace",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Ongoing status and Stop control for active FridaScope traces"
            setShowBadge(false)
            enableLights(false)
            enableVibration(false)
        }
        manager.createNotificationChannel(channel)
    }

    private fun notifySilently(notification: Notification) {
        runCatching {
            val manager = getSystemService(NotificationManager::class.java) ?: return
            manager.notify(NOTIFICATION_ID, notification)
        }
    }

    private fun buildNotification(
        snapshot: EngineSnapshot,
        elapsedSeconds: Long,
        stoppingNow: Boolean = false,
    ): Notification {
        val targetPkg = snapshot.packageName.ifBlank { fallbackPackageName }
        val title = if (stoppingNow) {
            "Stopping trace..."
        } else {
            NotificationContentFormatter.formatTitle(targetPkg, snapshot.status)
        }
        val eventCount = NotificationContentFormatter.totalAggregatedEvents(snapshot.events)
        val contentText = if (stoppingNow) {
            "Saving canonical JSON session report"
        } else {
            NotificationContentFormatter.formatContentText(
                elapsedSeconds = elapsedSeconds,
                eventCount = eventCount,
                detectionCount = snapshot.detections.size,
            )
        }

        val contentIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_OPEN_LIVE_REPORT, true)
        }
        val contentPendingIntent = PendingIntent.getActivity(
            this,
            CONTENT_REQUEST_CODE,
            contentIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val stopIntent = Intent(this, TraceForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            STOP_REQUEST_CODE,
            stopIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )

        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_trace)
            .setContentTitle(title)
            .setContentText(contentText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .setContentIntent(contentPendingIntent)

        if (!stoppingNow) {
            builder.addAction(0, "Stop", stopPendingIntent)
        }

        return builder.build()
    }

    private fun elapsedSecondsNow(): Long {
        if (traceStartedAtElapsedMs <= 0L) return 0L
        return ((SystemClock.elapsedRealtime() - traceStartedAtElapsedMs).coerceAtLeast(0L)) / 1_000L
    }
}
