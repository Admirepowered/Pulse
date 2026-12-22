package com.admirepowered.pulse.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.rounded.BrightnessAuto
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.East
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.ProxyMode
import com.admirepowered.pulse.ui.ThemeMode
import com.admirepowered.pulse.ui.theme.PulseThemeTokens

/**
 * FlClash-inspired ConnectedButtonGroup segmented control for Outbound Mode (Rule / Global / Direct).
 */
@Composable
fun ProxyModeChips(
    selected: ProxyMode,
    onModeChange: (ProxyMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    ConnectedSegmentedBar(
        items = ProxyMode.entries,
        selected = selected,
        onSelect = onModeChange,
        labelOf = { it.label },
        iconOf = { mode ->
            when (mode) {
                ProxyMode.Rule -> Icons.AutoMirrored.Rounded.AltRoute
                ProxyMode.Global -> Icons.Rounded.Public
                ProxyMode.Direct -> Icons.Rounded.East
            }
        },
        modifier = modifier,
    )
}

/**
 * FlClash-inspired segmented selector for ThemeMode (System / Light / Dark).
 */
@Composable
fun ThemeModeChips(
    selected: ThemeMode,
    onThemeChange: (ThemeMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    ConnectedSegmentedBar(
        items = ThemeMode.entries,
        selected = selected,
        onSelect = onThemeChange,
        labelOf = { it.label },
        iconOf = { mode ->
            when (mode) {
                ThemeMode.System -> Icons.Rounded.BrightnessAuto
                ThemeMode.Light -> Icons.Rounded.LightMode
                ThemeMode.Dark -> Icons.Rounded.DarkMode
            }
        },
        modifier = modifier,
    )
}

@Composable
fun <T> ConnectedSegmentedBar(
    items: List<T>,
    selected: T,
    onSelect: (T) -> Unit,
    labelOf: (T) -> String,
    iconOf: ((T) -> ImageVector)? = null,
    modifier: Modifier = Modifier,
) {
    val containerColor = PulseThemeTokens.colors.tonalBlock
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .background(containerColor)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(4.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        items.forEach { item ->
            val isSelected = item == selected
            val bgColor by animateColorAsState(
                targetValue = if (isSelected) MaterialTheme.colorScheme.primary else Color.Transparent,
                animationSpec = tween(durationMillis = 180),
                label = "segmentBg",
            )
            val contentColor by animateColorAsState(
                targetValue = if (isSelected) {
                    MaterialTheme.colorScheme.onPrimary
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                animationSpec = tween(durationMillis = 180),
                label = "segmentFg",
            )
            Box(
                modifier = Modifier
                    .weight(1f)
                    .height(40.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(bgColor)
                    .clickable { onSelect(item) },
                contentAlignment = Alignment.Center,
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 8.dp),
                ) {
                    if (iconOf != null) {
                        Icon(
                            imageVector = iconOf(item),
                            contentDescription = null,
                            tint = contentColor,
                            modifier = Modifier.size(17.dp),
                        )
                    }
                    Text(
                        text = labelOf(item),
                        style = MaterialTheme.typography.labelLarge.copy(
                            fontWeight = if (isSelected) FontWeight.SemiBold else FontWeight.Medium,
                        ),
                        color = contentColor,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}
