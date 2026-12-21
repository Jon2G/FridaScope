package com.fridascope.app

import com.fridascope.app.ui.AboutMetadata
import com.fridascope.engine.model.EngineSnapshot
import com.fridascope.engine.model.SessionReport
import com.fridascope.engine.model.TraceStatus
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AppPreferencesTest {

    private class InMemoryBooleanStore : BooleanPreferenceStore {
        private val values = LinkedHashMap<String, Boolean>()
        var syncWrites: Int = 0
            private set

        override fun getBoolean(key: String, defaultValue: Boolean): Boolean =
            values[key] ?: defaultValue

        override fun putBooleanSync(key: String, value: Boolean): Boolean {
            syncWrites += 1
            values[key] = value
            return true
        }
    }

    @Test
    fun avoidRootDetection_defaultsToTrueOnFreshInstall() {
        val store = InMemoryBooleanStore()
        val prefs = AppPreferences(store)

        assertTrue(prefs.isAvoidRootDetectionEnabled())
        assertEquals(0, store.syncWrites)
    }

    @Test
    fun avoidRootDetection_persistsSynchronouslyAcrossReinstantiation() {
        val store = InMemoryBooleanStore()
        val initialPrefs = AppPreferences(store)

        assertTrue(initialPrefs.setAvoidRootDetection(false))
        assertEquals(1, store.syncWrites)
        assertFalse(initialPrefs.isAvoidRootDetectionEnabled())

        // Simulate app restart after am force-stop with a fresh AppPreferences instance.
        val restartedPrefs = AppPreferences(store)
        assertFalse(restartedPrefs.isAvoidRootDetectionEnabled())

        assertTrue(restartedPrefs.setAvoidRootDetection(true))
        assertEquals(2, store.syncWrites)
        assertTrue(AppPreferences(store).isAvoidRootDetectionEnabled())
    }

    @Test
    fun resolveEffectiveAvoidRootDetection_usesOneShotOverrideWithoutMutatingPreference() {
        val store = InMemoryBooleanStore()
        val prefs = AppPreferences(store)

        assertTrue(resolveEffectiveAvoidRootDetection(prefs.isAvoidRootDetectionEnabled(), null))
        assertFalse(resolveEffectiveAvoidRootDetection(prefs.isAvoidRootDetectionEnabled(), false))
        assertTrue(prefs.isAvoidRootDetectionEnabled())
        assertEquals(0, store.syncWrites)

        prefs.setAvoidRootDetection(false)
        assertFalse(resolveEffectiveAvoidRootDetection(prefs.isAvoidRootDetectionEnabled(), null))
        assertTrue(resolveEffectiveAvoidRootDetection(prefs.isAvoidRootDetectionEnabled(), true))
        assertFalse(prefs.isAvoidRootDetectionEnabled())
    }

    @Test
    fun resolveDisplayedAvoidRootDetection_followsExactPrecedence() {
        val savedTrue = SessionReport(
            sessionId = "saved-1",
            packageName = "com.example.saved",
            startedAt = "2026-12-21T00:00:00Z",
            avoidRootDetection = true,
        )
        val savedFalse = savedTrue.copy(sessionId = "saved-2", avoidRootDetection = false)

        val activeTrue = EngineSnapshot(
            status = TraceStatus.RUNNING,
            sessionId = "live-1",
            packageName = "com.example.live",
            avoidRootDetection = true,
        )
        val activeFalse = activeTrue.copy(sessionId = "live-2", avoidRootDetection = false)
        val idle = EngineSnapshot(status = TraceStatus.IDLE, sessionId = null, avoidRootDetection = false)

        // 1. Saved report wins over active engine state and preference.
        assertTrue(resolveDisplayedAvoidRootDetection(savedTrue, activeFalse, preferenceValue = false))
        assertFalse(resolveDisplayedAvoidRootDetection(savedFalse, activeTrue, preferenceValue = true))

        // 2. When not viewing saved, non-null sessionId uses engineState (even if pref toggled mid-session).
        assertTrue(resolveDisplayedAvoidRootDetection(null, activeTrue, preferenceValue = false))
        assertFalse(resolveDisplayedAvoidRootDetection(null, activeFalse, preferenceValue = true))

        // 3. When idle with no session yet, falls back to user preference.
        assertTrue(resolveDisplayedAvoidRootDetection(null, idle, preferenceValue = true))
        assertFalse(resolveDisplayedAvoidRootDetection(null, idle, preferenceValue = false))
    }

    @Test
    fun aboutMetadata_exportsExpectedAppNameVersionAndGitHubUrl() {
        assertEquals("FridaScope", AboutMetadata.APP_NAME)
        assertEquals("https://github.com/Jon2G/FridaScope", AboutMetadata.GITHUB_URL)
        assertEquals("Version 0.1.0 (100)", AboutMetadata.formatVersion("0.1.0", 100))
        assertTrue(AboutMetadata.noBrowserFallbackMessage().contains(AboutMetadata.GITHUB_URL))
        assertTrue(AboutMetadata.DESCRIPTION.isNotBlank())
    }
}
