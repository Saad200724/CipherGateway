package com.ciphergateway.shield.service

import android.content.Context
import android.content.pm.PackageManager

data class TargetAiApp(
    val packageName: String,
    val displayName: String,
    val kind: String
)

object TargetAiApps {
    val AI_APPS = listOf(
        TargetAiApp("com.openai.chatgpt", "ChatGPT", "AI App"),
        TargetAiApp("com.google.android.apps.bard", "Google Gemini", "AI App"),
        TargetAiApp("com.google.android.googlequicksearchbox", "Google Assistant / Gemini", "AI App"),
        TargetAiApp("com.anthropic.claude", "Claude", "AI App"),
        TargetAiApp("ai.x.grok", "Grok", "AI App"),
        TargetAiApp("com.twitter.android", "X (Grok)", "AI App"),
        TargetAiApp("ai.perplexity.app", "Perplexity", "AI App"),
        TargetAiApp("com.deepseek.chat", "DeepSeek", "AI App"),
        TargetAiApp("com.microsoft.copilot", "Microsoft Copilot", "AI App"),
        TargetAiApp("com.quora.poe", "Poe", "AI App")
    )

    val BROWSERS = listOf(
        TargetAiApp("com.android.chrome", "Chrome", "Browser"),
        TargetAiApp("org.mozilla.firefox", "Firefox", "Browser"),
        TargetAiApp("com.brave.browser", "Brave", "Browser"),
        TargetAiApp("com.microsoft.emmx", "Edge", "Browser"),
        TargetAiApp("com.sec.android.app.sbrowser", "Samsung Internet", "Browser")
    )

    val ALL_GUARDED: List<TargetAiApp> = AI_APPS + BROWSERS

    private val PACKAGE_TO_NAME: Map<String, String> = ALL_GUARDED.associate { it.packageName to it.displayName }

    fun displayNameFor(packageName: String?): String {
        if (packageName == null) return "Unknown App"
        return PACKAGE_TO_NAME[packageName] ?: packageName.substringAfterLast('.').replaceFirstChar { it.uppercase() }
    }

    fun isGuardedPackage(packageName: String?, guardAllApps: Boolean): Boolean {
        if (packageName.isNullOrBlank()) return false
        if (packageName == "com.ciphergateway.shield") return false // handled directly in-app
        if (guardAllApps) return true
        return PACKAGE_TO_NAME.containsKey(packageName)
    }

    fun findInstalledTargetApps(context: Context): List<Pair<TargetAiApp, Boolean>> {
        val pm = context.packageManager
        return ALL_GUARDED.map { app ->
            val installed = try {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(app.packageName, 0)
                true
            } catch (_: PackageManager.NameNotFoundException) {
                false
            } catch (_: Throwable) {
                false
            }
            app to installed
        }
    }
}
