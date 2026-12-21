package io.netsentry.mobile

import android.content.res.Resources

/** Text chosen now and translated when shown, so it follows a change of language. */
typealias UiText = (Resources) -> String

fun ui(id: Int, vararg args: Any): UiText = { it.getString(id, *args) }

/** An error whose message the user reads. */
class UserError(val text: UiText) : Exception()

fun ensure(condition: Boolean, id: Int) {
    if (!condition) throw UserError(ui(id))
}

private val categoryNames = mapOf(
    "Router/Gateway" to R.string.cat_router, "Access Point" to R.string.cat_ap, "NAS" to R.string.cat_nas,
    "Printer" to R.string.cat_printer, "Computer" to R.string.cat_computer, "Mobile Phone" to R.string.cat_mobile,
    "Tablet" to R.string.cat_tablet, "IoT Device" to R.string.cat_iot, "TV/Media" to R.string.cat_tv,
    "Gaming" to R.string.cat_gaming, "Wearable" to R.string.cat_wearable, "Camera" to R.string.cat_camera,
    "Speaker" to R.string.cat_speaker, "Appliance" to R.string.cat_appliance,
    "Network Device" to R.string.cat_network, "Virtual Machine" to R.string.cat_virtual,
    "Audio / video" to R.string.cat_av, "Peripheral" to R.string.cat_peripheral, "Unknown" to R.string.unknown
)

private val detailWords = mapOf(
    "Gateway" to R.string.d_gateway, "Configured gateway" to R.string.d_configured_gateway,
    "Printing" to R.string.d_printing, "Secure printing" to R.string.d_secure_printing,
    "File sharing" to R.string.d_file_sharing, "Web" to R.string.d_web, "Secure web" to R.string.d_secure_web,
    "Audio" to R.string.d_audio, "Computer" to R.string.d_computer, "Connectable" to R.string.d_connectable,
    "Broadcast only" to R.string.d_broadcast, "Heart rate" to R.string.d_heart, "Battery" to R.string.d_battery,
    "Input device" to R.string.d_input, "Environmental sensing" to R.string.d_environment,
    "Open" to R.string.d_open, "Enhanced Open" to R.string.d_enhanced_open, "Enterprise" to R.string.d_enterprise,
    "Audio / video" to R.string.cat_av, "Phone" to R.string.cat_mobile, "Peripheral" to R.string.cat_peripheral
)

/** Categories and scan details are stored in English, which identification relies on; these translate them. */
fun Resources.category(name: String) = categoryNames[name]?.let(::getString) ?: name

fun Resources.detail(stored: String) = stored.split("  •  ").joinToString("  •  ") { entry ->
    entry.split(" · ").joinToString(" · ") { part ->
        val word = detailWords[part]
        when {
            word != null -> getString(word)
            part.startsWith("Model ") -> getString(R.string.d_model) + part.removePrefix("Model")
            part.endsWith(" data") -> getString(R.string.d_data, part.removeSuffix(" data"))
            part.endsWith(" MHz wide") -> part.removeSuffix("wide") + getString(R.string.d_wide)
            else -> part
        }
    }
}

/** A generated title can start with an English category. */
fun Resources.title(identity: Identity) =
    if (identity.title.startsWith("${identity.category} · "))
        category(identity.category) + identity.title.removePrefix(identity.category)
    else identity.title
