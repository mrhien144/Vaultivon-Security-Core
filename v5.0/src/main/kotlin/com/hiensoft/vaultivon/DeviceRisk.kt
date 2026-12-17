package com.hiensoft.vaultivon

import android.os.Build
import java.io.File

/** Advisory only. A compromised OS can hide all of these signals; absence is not proof of safety. */
internal object DeviceRisk {
    fun hasSignals():Boolean = Build.TAGS?.contains("test-keys")==true ||
        listOf("/system/bin/su","/system/xbin/su","/sbin/su","/system/app/Superuser.apk","/data/adb/magisk").any { runCatching { File(it).exists() }.getOrDefault(false) }
}
