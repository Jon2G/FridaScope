package com.fridascope.fixture

import android.app.Activity
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class SecondActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val label = TextView(this).apply {
            text = "FridaScope Fixture — SecondActivity"
            textSize = 18f
            setPadding(0, 0, 0, 24)
        }
        val backBtn = Button(this).apply {
            text = "Back to MainActivity"
            setOnClickListener { finish() }
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 96, 48, 48)
            addView(label)
            addView(backBtn)
        }
        setContentView(root)

        val autoFinishMs = intent?.getLongExtra("auto_finish_ms", 0L) ?: 0L
        if (autoFinishMs > 0L) {
            Handler(Looper.getMainLooper()).postDelayed({ finish() }, autoFinishMs)
        }
    }
}
