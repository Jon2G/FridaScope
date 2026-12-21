package com.fridascope.app

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.Drawable
import android.os.Build
import android.util.LruCache
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Locale

class AppCatalogRepository(context: Context) {
    private val appContext = context.applicationContext
    private val packageManager: PackageManager = appContext.packageManager
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    // Bounded 4 MiB in-memory cache of 96x96 launcher icons (~36 KiB each => ~110 icons max).
    private val iconCache = object : LruCache<String, Bitmap>(ICON_CACHE_MAX_KB) {
        override fun sizeOf(key: String, value: Bitmap): Int {
            return (value.allocationByteCount / 1024).coerceAtLeast(1)
        }
    }

    suspend fun loadInstalledApps(): List<InstalledAppInfo> = withContext(Dispatchers.IO) {
        val applications = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            packageManager.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0L))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledApplications(0)
        }

        applications
            .map { info ->
                val rawLabel = runCatching { info.loadLabel(packageManager)?.toString() }.getOrNull()
                val label = rawLabel?.trim()?.takeIf { it.isNotEmpty() } ?: info.packageName
                val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                InstalledAppInfo(
                    packageName = info.packageName,
                    label = label,
                    isSystemApp = isSystem,
                )
            }
            .sortedWith(
                compareBy<InstalledAppInfo>(
                    { it.label.lowercase(Locale.US) },
                    { it.packageName.lowercase(Locale.US) },
                )
            )
    }

    fun getCachedIcon(packageName: String): Bitmap? = iconCache.get(packageName)

    suspend fun loadAppIcon(packageName: String): Bitmap? {
        iconCache.get(packageName)?.let { return it }
        return withContext(Dispatchers.IO) {
            iconCache.get(packageName)?.let { return@withContext it }
            val drawable = runCatching { packageManager.getApplicationIcon(packageName) }.getOrNull()
                ?: return@withContext null
            val bitmap = renderDrawableToScaledBitmap(drawable, ICON_SIZE_PX)
            if (bitmap != null) {
                iconCache.put(packageName, bitmap)
            }
            bitmap
        }
    }

    fun loadRecents(): List<String> {
        val raw = prefs.getString(KEY_RECENTS_PACKAGES, null).orEmpty()
        if (raw.isBlank()) return emptyList()
        return raw.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .take(MAX_RECENTS)
            .toList()
    }

    fun recordRecent(packageName: String): List<String> {
        val trimmed = packageName.trim()
        if (trimmed.isEmpty()) return loadRecents()
        val updated = buildList {
            add(trimmed)
            for (existing in loadRecents()) {
                if (existing != trimmed && size < MAX_RECENTS) {
                    add(existing)
                }
            }
        }
        prefs.edit()
            .putString(KEY_RECENTS_PACKAGES, updated.joinToString("\n"))
            .apply()
        return updated
    }

    private fun renderDrawableToScaledBitmap(drawable: Drawable, sizePx: Int): Bitmap? {
        return runCatching {
            val bitmap = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(bitmap)
            drawable.setBounds(0, 0, sizePx, sizePx)
            drawable.draw(canvas)
            bitmap
        }.getOrNull()
    }

    companion object {
        private const val PREFS_NAME = "fridascope_app_catalog"
        private const val KEY_RECENTS_PACKAGES = "recents_packages"
        private const val MAX_RECENTS = 15
        private const val ICON_SIZE_PX = 96
        private const val ICON_CACHE_MAX_KB = 4 * 1024
    }
}
