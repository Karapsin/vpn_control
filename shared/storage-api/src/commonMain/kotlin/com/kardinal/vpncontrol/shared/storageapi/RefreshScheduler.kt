package com.kardinal.vpncontrol.shared.storageapi

import com.kardinal.vpncontrol.model.PersistedState

interface RefreshScheduler {
    suspend fun sync(state: PersistedState)

    /** Restore scheduling on startup without interrupting an already due worker. */
    suspend fun reconcile(state: PersistedState) = sync(state)

    suspend fun scheduleNext(state: PersistedState)

    fun cancel()
}
