package com.kardinal.vpncontrol

import androidx.lifecycle.ViewModelProvider
import com.kardinal.vpncontrol.data.ImportPreference

object MainActivityTestBridge {
    fun clearImportOverrides() {
        ImportTestHooks.clear()
    }

    fun setClipboardOverride(value: String?) {
        ImportTestHooks.clipboardTextOverride = value
    }

    fun invokeImportFromClipboard(activity: MainActivity, preference: ImportPreference) {
        activity.invokePrivate("importClipboardAs", preference)
    }

    fun invokePasteSubscriptionFromClipboard(activity: MainActivity) {
        activity.invokePrivate("pasteSubscriptionFromClipboard")
    }

    fun invokeImportFile(
        activity: MainActivity,
        preference: ImportPreference,
        raw: String,
    ) {
        val model = activity.ownerViewModel()
        model.beginDraftInput(preference)
        model.draftInput.read { raw.byteInputStream() }
    }

    fun invokeSubscriptionQrImport(activity: MainActivity, raw: String) =
        scan(activity, ImportPreference.SUBSCRIPTION, raw)

    fun invokeLocationQrImport(activity: MainActivity, raw: String) =
        scan(activity, ImportPreference.LOCATION, raw)

    fun invokeRoutingRulesQrImport(activity: MainActivity, raw: String) {
        activity.ownerViewModel().beginImportRoutingRules { scan(activity, ImportPreference.ROUTING_RULES, raw) }
    }

    private fun scan(activity: MainActivity, preference: ImportPreference, raw: String) {
        ImportTestHooks.qrContentsOverride = raw
        try { activity.invokePrivate("launchQrScanner", preference) }
        finally { ImportTestHooks.qrContentsOverride = null }
    }

    private fun MainActivity.ownerViewModel() =
        ViewModelProvider(this, MainViewModel.factory(applicationContext))[MainViewModel::class.java]

    private fun MainActivity.invokePrivate(name: String, vararg args: Any) {
        val argTypes = args.map { it.javaClass }.toTypedArray()
        val method = MainActivity::class.java.getDeclaredMethod(name, *argTypes)
        method.isAccessible = true
        method.invoke(this, *args)
    }
}
