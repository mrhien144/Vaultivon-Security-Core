package com.hiensoft.vaultivon

import android.os.Build
import android.view.MotionEvent
import android.view.Window
import android.view.WindowManager

/** Defense in depth; does not claim to protect a compromised OS or accessibility service. */
object SecureWindow {
    fun apply(window:Window){
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if(Build.VERSION.SDK_INT>=33) (window.context as? android.app.Activity)?.setRecentsScreenshotEnabled(false)
        if(Build.VERSION.SDK_INT>=31)window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured=true
        if(Build.VERSION.SDK_INT>=34)window.decorView.setAccessibilityDataSensitive(android.view.View.ACCESSIBILITY_DATA_SENSITIVE_YES)
    }
    fun obscured(event:MotionEvent):Boolean =
        (event.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED)!=0 ||
        (Build.VERSION.SDK_INT>=29 && (event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)!=0)
}
