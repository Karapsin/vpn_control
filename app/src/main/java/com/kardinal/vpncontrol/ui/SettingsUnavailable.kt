package com.kardinal.vpncontrol.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.kardinal.vpncontrol.model.AppLanguage
import com.kardinal.vpncontrol.shared.ui.UiText
import com.kardinal.vpncontrol.shared.ui.VpnControlColors
import com.kardinal.vpncontrol.shared.ui.appLayoutDirection
import com.kardinal.vpncontrol.shared.ui.rememberAppStrings
import java.util.Locale

/** The saved language itself may be unavailable. Only the device locale is authoritative here. */
@Composable
internal fun SettingsUnavailable(loading: Boolean, retry: () -> Unit) {
    Box(Modifier.fillMaxSize().background(VpnControlColors.AppBackground).safeDrawingPadding(),
        contentAlignment = Alignment.Center) {
        if (loading) {
            CircularProgressIndicator(color = Color(0xFF9ED6FF))
            return@Box
        }
        val strings = rememberAppStrings(AppLanguage.SYSTEM, Locale.getDefault().language)
        CompositionLocalProvider(LocalLayoutDirection provides appLayoutDirection(strings.language)) {
            Column(Modifier.widthIn(max = 480.dp).verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Text(strings.get(UiText.APP_TITLE), color = Color.White, style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.semantics { heading() })
                Text(strings.get(UiText.SAVED_SETTINGS_UNREADABLE), color = Color(0xFFD3E3EE),
                    style = MaterialTheme.typography.bodyLarge, modifier = Modifier.testTag("settings-unreadable")
                        .semantics { liveRegion = LiveRegionMode.Polite })
                Button(onClick = retry, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("settings-retry"),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF9ED6FF), contentColor = Color(0xFF082438))) {
                    Text(strings.get(UiText.READ_SETTINGS_AGAIN))
                }
            }
        }
    }
}
