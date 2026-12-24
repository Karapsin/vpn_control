package com.kardinal.vpncontrol

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import com.kardinal.vpncontrol.model.AppMode
import com.kardinal.vpncontrol.vpn.AndroidVpnService
import kotlinx.coroutines.CancellationException

/** Replacement terminates the old process and its sticky service. */
class AndroidUpdateReplacementReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val app = context.applicationContext
        val broadcast = goAsync()
        requestAndroidRecovery(app).invokeOnCompletion { broadcast.finish() }
    }
}

internal fun requestAndroidRecovery(app: Context, foreground: ((AndroidApplicationOwner) -> Boolean)? = null): kotlinx.coroutines.Job {
    val owner = AndroidApplicationOwner.get(app)
    return owner.commands.launch {
        try {
            requestReplacementRecovery(
                observed = { owner.runtimeObserver.state.value.knowledge },
                snapshot = { owner.storage.configurationSnapshot().value },
                recovery = owner.runtimeRecovery,
                eligible = { mode ->
                    !owner.commands.busy.value && foreground?.invoke(owner) != false &&
                        (mode != AppMode.VPN || VpnService.prepare(app) == null)
                },
                start = { sequence ->
                    app.startForegroundService(Intent(app, AndroidVpnService::class.java)
                        .setAction(AndroidVpnService.ACTION_RESTORE)
                        .putExtra(AndroidVpnService.EXTRA_RESTORE_SEQUENCE, sequence))
                },
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (failure: Exception) {
            // Never log the contents or location of recovery records.
            Log.w("VpnControl", "Reconnect unavailable: ${failure.javaClass.simpleName}")
        }
    }
}
