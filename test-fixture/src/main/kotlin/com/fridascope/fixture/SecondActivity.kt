package com.fridascope.fixture

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.TypedValue
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class SecondActivity : Activity() {
    private fun dp(value: Int): Int = TypedValue.applyDimension(
        TypedValue.COMPLEX_UNIT_DIP,
        value.toFloat(),
        resources.displayMetrics,
    ).toInt()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        actionBar?.hide()
        window.statusBarColor = Color.parseColor("#0B1014")
        window.navigationBarColor = Color.parseColor("#0B1014")

        val label = TextView(this).apply {
            text = "FridaScope Fixture — SecondActivity"
            textSize = 20f
            typeface = Typeface.create(Typeface.DEFAULT, Typeface.BOLD)
            setTextColor(Color.parseColor("#00E676"))
            setPadding(0, 0, 0, dp(16))
        }
        val backBtn = Button(this).apply {
            text = "Back to MainActivity"
            isAllCaps = false
            setTextColor(Color.parseColor("#E6EDF3"))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(10).toFloat()
                setColor(Color.parseColor("#18222B"))
                setStroke(dp(1), Color.parseColor("#2A3947"))
            }
            setPadding(dp(16), dp(12), dp(16), dp(12))
            setOnClickListener { finish() }
        }
        val pad = dp(20)
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B1014"))
            setPadding(pad, pad, pad, pad)
            addView(label)
            addView(backBtn)
        }
        root.setOnApplyWindowInsetsListener { _, insets ->
            val top = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout()).top
            } else {
                @Suppress("DEPRECATION") insets.systemWindowInsetTop
            }
            root.setPadding(pad, top + pad, pad, pad)
            insets
        }
        setContentView(root)

        val autoFinishMs = intent?.getLongExtra("auto_finish_ms", 0L) ?: 0L
        if (autoFinishMs > 0L) {
            Handler(Looper.getMainLooper()).postDelayed({ finish() }, autoFinishMs)
        }
    }
}
