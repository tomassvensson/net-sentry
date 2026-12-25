package io.netsentry.mobile

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val dark = darkColorScheme(
    primary = Color(0xFF60E0C0), onPrimary = Color(0xFF0B1421), secondary = Color(0xFF92C7FF),
    onSecondary = Color(0xFF0B1421), tertiary = Color(0xFFFFCD66), tertiaryContainer = Color(0xFF3A2D1C),
    onTertiaryContainer = Color(0xFFEAF2FB), background = Color(0xFF0B1421), onBackground = Color(0xFFEAF2FB),
    surface = Color(0xFF162638), onSurface = Color(0xFFEAF2FB), onSurfaceVariant = Color(0xFFA8BBD0),
    error = Color(0xFFFFAC91))

private val light = lightColorScheme(
    primary = Color(0xFF00695C), onPrimary = Color.White, secondary = Color(0xFF155A9C), onSecondary = Color.White,
    tertiary = Color(0xFF8A5300), tertiaryContainer = Color(0xFFFFE9C2), onTertiaryContainer = Color(0xFF2B1B00),
    background = Color(0xFFF4F7FB), onBackground = Color(0xFF0B1421), surface = Color.White,
    onSurface = Color(0xFF0B1421), onSurfaceVariant = Color(0xFF46586C), error = Color(0xFFA83216))

private val sentryShapes = Shapes(
    small = RoundedCornerShape(6.dp),
    medium = RoundedCornerShape(10.dp),
    large = RoundedCornerShape(16.dp),
)

/** Follows the system's light or dark setting. */
@Composable
fun NetSentryTheme(content: @Composable () -> Unit) =
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) dark else light, shapes = sentryShapes, content = content)
