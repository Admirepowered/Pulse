package com.admirepowered.pulse.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import com.admirepowered.pulse.ui.ThemeMode

@Immutable
data class PulseSemanticColors(
    val pageBackground: Color,
    val cardSurface: Color,
    val cardBorder: Color,
    val tonalBlock: Color,
    val navBarSurface: Color,
    val success: Color,
    val successContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val danger: Color,
    val dangerContainer: Color,
    val downloadAccent: Color,
    val uploadAccent: Color,
    val mutedText: Color,
    val subtleDivider: Color,
)

private val LightSemanticColors = PulseSemanticColors(
    pageBackground = Color(0xFFF3F5F9),
    cardSurface = Color(0xFFFFFFFF),
    cardBorder = Color(0x140F172A),
    tonalBlock = Color(0xFFF0F3F8),
    navBarSurface = Color(0xFAFFFFFF),
    success = Color(0xFF159A5B),
    successContainer = Color(0xFFE3F7EC),
    warning = Color(0xFFD97706),
    warningContainer = Color(0xFFFEF3C7),
    danger = Color(0xFFDC2626),
    dangerContainer = Color(0xFFFEE2E2),
    downloadAccent = Color(0xFF0D9488),
    uploadAccent = Color(0xFF3B82F6),
    mutedText = Color(0xFF64748B),
    subtleDivider = Color(0x120F172A),
)

private val DarkSemanticColors = PulseSemanticColors(
    pageBackground = Color(0xFF0E1116),
    cardSurface = Color(0xFF171B22),
    cardBorder = Color(0x18FFFFFF),
    tonalBlock = Color(0xFF202630),
    navBarSurface = Color(0xF514181F),
    success = Color(0xFF34D399),
    successContainer = Color(0xFF113328),
    warning = Color(0xFFFBBF24),
    warningContainer = Color(0xFF382A12),
    danger = Color(0xFFF87171),
    dangerContainer = Color(0xFF3D191B),
    downloadAccent = Color(0xFF2DD4BF),
    uploadAccent = Color(0xFF60A5FA),
    mutedText = Color(0xFF94A3B8),
    subtleDivider = Color(0x14FFFFFF),
)

val LocalPulseColors = staticCompositionLocalOf { LightSemanticColors }
val LocalHasCustomBackground = staticCompositionLocalOf { false }

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F766E),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCCFBF1),
    onPrimaryContainer = Color(0xFF063733),
    secondary = Color(0xFF475569),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE2E8F0),
    onSecondaryContainer = Color(0xFF1E293B),
    tertiary = Color(0xFF2563EB),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFDBEAFE),
    onTertiaryContainer = Color(0xFF1E3A8A),
    background = Color(0xFFF3F5F9),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFEEF2F6),
    onSurfaceVariant = Color(0xFF475569),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF8FAFC),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFEEF2F6),
    surfaceContainerHighest = Color(0xFFE2E8F0),
    outline = Color(0xFF94A3B8),
    outlineVariant = Color(0xFFE2E8F0),
    error = Color(0xFFDC2626),
    onError = Color.White,
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF2DD4BF),
    onPrimary = Color(0xFF042F2E),
    primaryContainer = Color(0xFF134E4A),
    onPrimaryContainer = Color(0xFFCCFBF1),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    secondaryContainer = Color(0xFF242B36),
    onSecondaryContainer = Color(0xFFE2E8F0),
    tertiary = Color(0xFF60A5FA),
    onTertiary = Color(0xFF0F172A),
    tertiaryContainer = Color(0xFF1E3A5F),
    onTertiaryContainer = Color(0xFFDBEAFE),
    background = Color(0xFF0E1116),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF171B22),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF202630),
    onSurfaceVariant = Color(0xFF94A3B8),
    surfaceContainerLowest = Color(0xFF0E1116),
    surfaceContainerLow = Color(0xFF14181F),
    surfaceContainer = Color(0xFF171B22),
    surfaceContainerHigh = Color(0xFF202630),
    surfaceContainerHighest = Color(0xFF2A3240),
    outline = Color(0xFF64748B),
    outlineVariant = Color(0xFF2B3340),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A),
    errorContainer = Color(0xFF5C191D),
    onErrorContainer = Color(0xFFFEE2E2),
)

private val PulseShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(28.dp),
)

private val PulseTypography = Typography(
    headlineLarge = TextStyle(
        fontSize = 30.sp,
        lineHeight = 36.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = (-0.5).sp,
    ),
    headlineMedium = TextStyle(
        fontSize = 24.sp,
        lineHeight = 30.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = (-0.3).sp,
    ),
    headlineSmall = TextStyle(
        fontSize = 21.sp,
        lineHeight = 27.sp,
        fontWeight = FontWeight.Bold,
        letterSpacing = (-0.2).sp,
    ),
    titleLarge = TextStyle(
        fontSize = 18.sp,
        lineHeight = 24.sp,
        fontWeight = FontWeight.SemiBold,
    ),
    titleMedium = TextStyle(
        fontSize = 15.sp,
        lineHeight = 21.sp,
        fontWeight = FontWeight.SemiBold,
    ),
    titleSmall = TextStyle(
        fontSize = 14.sp,
        lineHeight = 19.sp,
        fontWeight = FontWeight.Medium,
    ),
    bodyLarge = TextStyle(
        fontSize = 15.sp,
        lineHeight = 22.sp,
        fontWeight = FontWeight.Normal,
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp,
        fontWeight = FontWeight.Normal,
    ),
    bodySmall = TextStyle(
        fontSize = 12.sp,
        lineHeight = 17.sp,
        fontWeight = FontWeight.Normal,
    ),
    labelLarge = TextStyle(
        fontSize = 13.sp,
        lineHeight = 18.sp,
        fontWeight = FontWeight.SemiBold,
    ),
    labelMedium = TextStyle(
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontWeight = FontWeight.Medium,
    ),
    labelSmall = TextStyle(
        fontSize = 11.sp,
        lineHeight = 14.sp,
        fontWeight = FontWeight.Medium,
    ),
)

object PulseThemeTokens {
    val colors: PulseSemanticColors
        @Composable get() = LocalPulseColors.current

    val hasCustomBackground: Boolean
        @Composable get() = LocalHasCustomBackground.current
}

@Composable
fun PulseTheme(
    themeMode: ThemeMode,
    content: @Composable () -> Unit,
) {
    val darkTheme = when (themeMode) {
        ThemeMode.System -> isSystemInDarkTheme()
        ThemeMode.Light -> false
        ThemeMode.Dark -> true
    }
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window
            if (window != null) {
                val controller = WindowCompat.getInsetsController(window, view)
                controller.isAppearanceLightStatusBars = !darkTheme
                controller.isAppearanceLightNavigationBars = !darkTheme
            }
        }
    }
    val semanticColors = if (darkTheme) DarkSemanticColors else LightSemanticColors
    CompositionLocalProvider(LocalPulseColors provides semanticColors) {
        MaterialTheme(
            colorScheme = if (darkTheme) DarkColors else LightColors,
            typography = PulseTypography,
            shapes = PulseShapes,
            content = content,
        )
    }
}
