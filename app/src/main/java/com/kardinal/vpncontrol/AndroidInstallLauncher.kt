package com.kardinal.vpncontrol

import android.app.ActivityManager
import android.content.ComponentName
import android.content.Intent
import java.util.UUID

/** Stable public identity of an interaction task. Never persist the authorization token. */
internal data class AndroidInstallTask(val id: Int, val operationId: String) {
    init {
        require(id >= 0 && UUID.fromString(operationId).toString() == operationId)
    }

    /** A recycled task number does not identify the previous handoff. */
    fun matches(taskId: Int, identifier: String?, interactionRoot: Boolean, running: Boolean,
                activities: Int, topPackage: String?, installerPackage: String): Boolean {
        if (id != taskId || operationId != identifier || !interactionRoot || !running || activities <= 0) return false
        // Never move an unrelated screen or launch a duplicate on ambiguous visibility.
        check(installerPackage.isNotBlank() && topPackage == installerPackage)
        return true
    }
}

internal fun interface AndroidInstallLauncher : (Intent) -> Unit {
    override fun invoke(intent: Intent)
    fun task(): AndroidInstallTask? = null
    fun resume(previous: AndroidInstallTask, installerPackage: String): Boolean = false
}

internal class AndroidInstallActivityLauncher(
    private val activity: AndroidControlInteractionActivity,
    private val requireVisible: () -> Unit,
) : AndroidInstallLauncher {
    override fun task() = activity.intent.identifier?.let { AndroidInstallTask(activity.taskId, it) }

    override fun resume(previous: AndroidInstallTask, installerPackage: String): Boolean {
        val root = ComponentName(activity, AndroidControlInteractionActivity::class.java)
        val task = activity.getSystemService(ActivityManager::class.java).appTasks.filter {
            val info = it.taskInfo
            previous.matches(info.taskId, info.baseIntent.identifier, info.baseIntent.component == root,
                info.isRunning, info.numActivities, info.topActivity?.packageName, installerPackage)
        }
        if (task.isEmpty()) return false
        requireVisible()
        task.single().moveToFront()
        return true
    }

    override fun invoke(intent: Intent) {
        requireVisible()
        @Suppress("DEPRECATION")
        val sender = intent.getParcelableExtra<android.content.IntentSender>(
            AndroidPackageInstallSessions.INSTALL_CONFIRMATION)
        if (sender != null) activity.startIntentSender(sender, null, 0, 0, 0)
        else activity.startActivity(intent)
    }
}
