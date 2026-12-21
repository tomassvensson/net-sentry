package io.netsentry.mobile

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp

/** Why a scan returned nothing or less than expected, and the way out. */
enum class Problem(val title: Int, val text: Int, val fix: Int?) {
    PERMISSION(R.string.problem_permission_title, R.string.problem_permission_text, R.string.problem_permission_fix),
    LOCATION(R.string.problem_location_title, R.string.problem_location_text, R.string.problem_location_fix),
    WIFI(R.string.problem_wifi_title, R.string.problem_wifi_text, R.string.problem_wifi_fix),
    BLUETOOTH(R.string.problem_bluetooth_title, R.string.problem_bluetooth_text, R.string.problem_bluetooth_fix),
    LAN(R.string.problem_lan_title, R.string.problem_lan_text, R.string.problem_lan_fix),
    PING(R.string.problem_ping_title, R.string.problem_ping_text, R.string.problem_ping_fix),
    THROTTLED(R.string.problem_throttled_title, R.string.problem_throttled_text, R.string.problem_retry),
    NOTHING(R.string.problem_nothing_title, 0, R.string.problem_retry);

    fun explanation(radio: Radio) = if (this != NOTHING) text else when (radio) {
        Radio.LAN -> R.string.nothing_lan
        Radio.WIFI -> R.string.nothing_wifi
        Radio.BLE -> R.string.nothing_ble
        Radio.CLASSIC -> R.string.nothing_classic
    }

    /** The settings screen that solves this, or null when scanning again is the remedy. */
    fun settings(context: Context): Intent? = when (this) {
        PERMISSION -> Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:${context.packageName}"))
        LOCATION -> Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)
        WIFI, LAN -> if (Build.VERSION.SDK_INT >= 29) Intent(Settings.Panel.ACTION_WIFI) else Intent(Settings.ACTION_WIFI_SETTINGS)
        BLUETOOTH -> Intent(Settings.ACTION_BLUETOOTH_SETTINGS)
        PING -> Intent(Settings.ACTION_WIRELESS_SETTINGS)
        THROTTLED, NOTHING -> null
    }
}

@Composable
fun ProblemCard(problem: Problem, radio: Radio, retry: () -> Unit) {
    val context = LocalContext.current
    Column(Modifier.fillMaxWidth().background(Color(0xFF3A2D1C), RoundedCornerShape(16.dp)).padding(16.dp)
        .semantics { liveRegion = LiveRegionMode.Polite }) {
        Text(stringResource(problem.title), fontWeight = FontWeight.Bold, color = Color(0xFFFFCD66))
        Text(stringResource(problem.explanation(radio)), color = Color(0xFFEAF2FB))
        problem.fix?.let { label ->
            Button(onClick = {
                val intent = problem.settings(context)
                if (intent == null) retry()
                // Some devices lack a particular settings screen.
                else if (runCatching { context.startActivity(intent) }.isFailure)
                    runCatching { context.startActivity(Intent(Settings.ACTION_SETTINGS)) }
            }) { Text(stringResource(label)) }
        }
    }
}

/** Explains a permission before Android asks for it. */
@Composable
fun Rationale(location: Boolean, proceed: () -> Unit, demo: () -> Unit, dismiss: () -> Unit) {
    AlertDialog(onDismissRequest = dismiss,
        title = { Text(stringResource(if (location) R.string.rationale_location_title else R.string.rationale_nearby_title)) },
        text = { Text(stringResource(if (location) R.string.rationale_location_text else R.string.rationale_nearby_text)) },
        confirmButton = { Button(onClick = proceed) { Text(stringResource(R.string.continue_)) } },
        dismissButton = {
            Row {
                TextButton(onClick = dismiss) { Text(stringResource(R.string.cancel)) }
                TextButton(onClick = demo) { Text(stringResource(R.string.try_demo)) }
            }
        })
}
