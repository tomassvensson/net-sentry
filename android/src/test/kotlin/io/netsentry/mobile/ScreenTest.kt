package io.netsentry.mobile

import android.content.res.Configuration
import androidx.compose.ui.test.*
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.Locale

/** Drives the real activity in each language, without radios. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36], qualifiers = "w360dp-h740dp")
class ScreenTest {
    @get:Rule val app = createAndroidComposeRule<MainActivity>()

    private fun text(id: Int) = app.activity.getString(id)

    private fun awaitLoaded() = app.waitUntil(30_000) {
        app.onAllNodes(hasText(text(R.string.scan_lan)) and isEnabled()).fetchSemanticsNodes().isNotEmpty()
    }

    private fun walkThrough() {
        awaitLoaded()
        app.onNodeWithText(text(R.string.limits_lan)).assertExists()
        // Wi-Fi asks for location only after explaining why.
        app.onNodeWithText(text(R.string.tab_wifi)).performClick()
        app.onNodeWithText(text(R.string.scan_wifi)).performClick()
        app.onNodeWithText(text(R.string.rationale_location_title)).assertExists()
        app.onNodeWithText(text(R.string.cancel)).performClick()
        app.onNodeWithText(text(R.string.tab_lan)).performClick()
        app.onNodeWithText(text(R.string.try_demo)).performClick()
        app.onNode(hasScrollToNodeAction()).performScrollToNode(hasText("Demo Printer"))
        app.onNodeWithText("Demo Printer").performClick()
        app.onNodeWithText(app.activity.getString(R.string.field_category, text(R.string.cat_printer))).assertExists()
    }

    @Test fun english() = walkThrough()

    @Test @Config(qualifiers = "+de") fun german() {
        walkThrough()
        assertEquals("Mein Netzwerk scannen", text(R.string.scan_lan))
    }

    @Test @Config(qualifiers = "+fr") fun french() {
        walkThrough()
        assertEquals("Analyser mon réseau", text(R.string.scan_lan))
    }

    @Test @Config(qualifiers = "+de", fontScale = 2f) fun largeGermanTextKeepsTheMainAction() {
        awaitLoaded()
        app.onNodeWithText(text(R.string.scan_lan)).assertIsDisplayed()
        app.onNodeWithText(text(R.string.try_demo)).assertIsDisplayed()
    }

    @Test fun offersAReportWhenNothingMatches() {
        awaitLoaded()
        app.onNodeWithText(text(R.string.try_demo)).performClick()
        app.onNode(hasSetTextAction()).performTextInput("no such device")
        app.onNode(hasScrollToNodeAction()).performScrollToNode(hasText(text(R.string.missing_link)))
        // The dialog is not opened: under Robolectric a text field in a dialog never settles.
        app.onNodeWithText(text(R.string.missing_link)).assertHasClickAction()
    }

    @Test fun translatesStoredDetails() {
        val german = Configuration(app.activity.resources.configuration).apply { setLocale(Locale.GERMANY) }
        val text = app.activity.createConfigurationContext(german).resources
        assertEquals("Ping 2.4 ms  •  Drucken · 631  •  Modell X1",
            text.detail("Ping 2.4 ms  •  Printing · 631  •  Model X1"))
        assertEquals("Apple-Daten · Verbindbar · Akku", text.detail("Apple data · Connectable · Battery"))
    }
}
