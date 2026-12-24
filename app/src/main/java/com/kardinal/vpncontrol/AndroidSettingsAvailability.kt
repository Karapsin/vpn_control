package com.kardinal.vpncontrol

import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlResult
import java.io.IOException
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.retryWhen

/** Only classify failures at a settings read boundary. Cancellation and programming errors propagate. */
internal fun Throwable.isUnreadableSettings(): Boolean =
    this is IOException || this is ClassCastException || this is IllegalArgumentException

internal const val UNREADABLE_SETTINGS_WARNING = "SAVED_SETTINGS_UNREADABLE"

internal fun unavailableSettings(controllerId: String, requestId: String) = ControlResult(
    controllerId = controllerId, requestId = requestId, code = ControlCode.PERSISTENCE_FAILED,
    configurationRevision = 0, final = true, warnings = listOf(UNREADABLE_SETTINGS_WARNING,
        "CONFIGURATION_REVISION_UNAVAILABLE", "ACTIVE_RUNTIME_IDENTITY_UNAVAILABLE", "PENDING_RESTART_STATE_UNAVAILABLE"),
)

internal enum class AndroidSettingsAvailability { LOADING, READY, UNREADABLE }

/** Wait for explicit retry without caching a preference snapshot or replaying a previous button press. */
internal class AndroidSettingsObservation {
    private val current = MutableStateFlow(AndroidSettingsAvailability.LOADING)
    val availability = current.asStateFlow()
    private val retries = Channel<Unit>(Channel.CONFLATED)

    fun <T> observe(source: Flow<T>): Flow<T> = source.retryWhen { cause, _ ->
        if (!cause.isUnreadableSettings()) return@retryWhen false
        current.value = AndroidSettingsAvailability.UNREADABLE
        retries.receive()
        true
    }

    fun projected() { current.value = AndroidSettingsAvailability.READY }

    fun retry() {
        if (current.compareAndSet(AndroidSettingsAvailability.UNREADABLE, AndroidSettingsAvailability.LOADING)) {
            retries.trySend(Unit)
        }
    }
}
