package com.kardinal.vpncontrol.desktop

import com.kardinal.vpncontrol.model.ControlCode
import com.kardinal.vpncontrol.model.ControlOperationPhase
import com.kardinal.vpncontrol.shared.ui.AppStrings
import com.kardinal.vpncontrol.shared.ui.UiText

internal fun AppStrings.operationPhase(phase: ControlOperationPhase, code: ControlCode? = null): String =
    when (phase) {
        ControlOperationPhase.QUEUED -> get(UiText.OPERATION_QUEUED)
        ControlOperationPhase.RUNNING -> get(UiText.OPERATION_RUNNING)
        ControlOperationPhase.SUCCEEDED -> get(UiText.OPERATION_SUCCEEDED)
        ControlOperationPhase.FAILED -> format(UiText.OPERATION_FAILED, (code ?: ControlCode.RUNTIME_FAILED).wireName)
        ControlOperationPhase.CANCELLING -> get(UiText.OPERATION_CANCELLING)
        ControlOperationPhase.CANCELLED -> get(UiText.OPERATION_CANCELLED)
        ControlOperationPhase.AWAITING_USER -> get(UiText.OPERATION_AWAITING_USER)
    }
