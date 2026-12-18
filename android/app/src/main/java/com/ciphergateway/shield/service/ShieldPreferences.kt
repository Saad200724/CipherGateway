package com.ciphergateway.shield.service

import android.content.Context
import android.content.SharedPreferences

/**
 * Stores ONLY non-sensitive runtime toggles (Shield ON/OFF, Proxy LAN bind, Clipboard opt-in).
 * Zero secrets, prompts, or tokens are ever written to SharedPreferences or disk.
 */
class ShieldPreferences(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("cipher_shield_prefs", Context.MODE_PRIVATE)

    var shieldEnabled: Boolean
        get() = prefs.getBoolean("shield_enabled", true)
        set(v) = prefs.edit().putBoolean("shield_enabled", v).apply()

    var autoMaskTyping: Boolean
        get() = prefs.getBoolean("auto_mask_typing", true)
        set(v) = prefs.edit().putBoolean("auto_mask_typing", v).apply()

    var guardAllApps: Boolean
        get() = prefs.getBoolean("guard_all_apps", false)
        set(v) = prefs.edit().putBoolean("guard_all_apps", v).apply()

    var clipboardGuardEnabled: Boolean
        get() = prefs.getBoolean("clipboard_guard_enabled", false)
        set(v) = prefs.edit().putBoolean("clipboard_guard_enabled", v).apply()

    var proxyEnabled: Boolean
        get() = prefs.getBoolean("proxy_enabled", true)
        set(v) = prefs.edit().putBoolean("proxy_enabled", v).apply()

    var proxyLanBind: Boolean
        get() = prefs.getBoolean("proxy_lan_bind", false)
        set(v) = prefs.edit().putBoolean("proxy_lan_bind", v).apply()

    var autoImageGuard: Boolean
        get() = prefs.getBoolean("auto_image_guard", true)
        set(v) = prefs.edit().putBoolean("auto_image_guard", v).apply()

    var ghostTwinMode: Boolean
        get() = prefs.getBoolean("ghost_twin_mode", false)
        set(v) = prefs.edit().putBoolean("ghost_twin_mode", v).apply()

    var warRoomHost: String
        get() = prefs.getString("war_room_host", "") ?: ""
        set(v) = prefs.edit().putString("war_room_host", v.trim()).apply()

    var hudVisible: Boolean
        get() = prefs.getBoolean("hud_visible", true)
        set(v) = prefs.edit().putBoolean("hud_visible", v).apply()
}
