package com.admirepowered.pulse.ui.screens

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.DataUsage
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Storage
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.ProxyMode
import com.admirepowered.pulse.ui.PulseAppState
import com.admirepowered.pulse.ui.SubscriptionInfoItem
import com.admirepowered.pulse.ui.components.ProxyModeChips
import com.admirepowered.pulse.ui.components.PulseCard
import com.admirepowered.pulse.ui.components.PulseCardHeader
import com.admirepowered.pulse.ui.components.PulseMetricCard
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens
import kotlinx.coroutines.delay

@Composable
fun DashboardScreen(
    state: PulseAppState,
    onToggleVpn: (Boolean) -> Unit,
    onModeChange: (ProxyMode) -> Unit,
    onRestartCore: () -> Unit,
    onRefresh: () -> Unit,
    onOpenProfiles: () -> Unit = {},
    onOpenProxies: () -> Unit = {},
    onOpenConnections: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    var downloadSpeedPoints by remember { mutableStateOf<List<Long>>(emptyList()) }
    var uploadSpeedPoints by remember { mutableStateOf<List<Long>>(emptyList()) }

    LaunchedEffect(state.vpnRunning) {
        while (state.vpnRunning) {
            onRefresh()
            delay(2_000)
        }
    }
    LaunchedEffect(state.vpnRunning, state.traffic.downloadSpeedBytes, state.traffic.uploadSpeedBytes) {
        if (state.vpnRunning) {
            downloadSpeedPoints = (downloadSpeedPoints + state.traffic.downloadSpeedBytes).takeLast(28)
            uploadSpeedPoints = (uploadSpeedPoints + state.traffic.uploadSpeedBytes).takeLast(28)
        } else {
            downloadSpeedPoints = emptyList()
            uploadSpeedPoints = emptyList()
        }
    }

    val activeProfile = remember(state.profiles, state.selectedProfileId) {
        state.profiles.firstOrNull { it.id == state.selectedProfileId }
    }
    val primaryGroup = remember(state.proxyGroups) {
        state.proxyGroups.firstOrNull { it.selectedName.isNotBlank() }
    }
    val activeNodeSummary = remember(primaryGroup, state.selectedProxyId) {
        when {
            primaryGroup != null -> primaryGroup.selectedName
            state.selectedProxyId.isNotBlank() -> state.selectedProxyId
            else -> "未选择"
        }
    }
    val activeGroupLabel = primaryGroup?.name ?: "节点"

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            DashboardTopHeader(
                vpnRunning = state.vpnRunning,
                coreRestarting = state.coreRestarting,
                onRefresh = onRefresh,
                onRestartCore = onRestartCore,
            )
        }

        item {
            RunStatusHeroCard(
                vpnRunning = state.vpnRunning,
                profileName = activeProfile?.name ?: "未选择订阅",
                activeGroupLabel = activeGroupLabel,
                activeNodeName = activeNodeSummary,
                coreStatus = dashboardCoreStatus(state),
                onToggleVpn = onToggleVpn,
                onOpenProfiles = onOpenProfiles,
                onOpenProxies = onOpenProxies,
            )
        }

        item {
            PulseCard(shape = RoundedCornerShape(24.dp)) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    PulseCardHeader(
                        icon = Icons.AutoMirrored.Rounded.AltRoute,
                        title = "出站模式",
                    ) {
                        Text(
                            text = state.proxyMode.label,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    ProxyModeChips(
                        selected = state.proxyMode,
                        onModeChange = onModeChange,
                    )
                }
            }
        }

        item {
            FlTrafficCard(
                downloadSpeed = state.traffic.downloadSpeed,
                uploadSpeed = state.traffic.uploadSpeed,
                downloadTotal = state.traffic.downloadTotal,
                uploadTotal = state.traffic.uploadTotal,
                downloadPoints = downloadSpeedPoints,
                uploadPoints = uploadSpeedPoints,
            )
        }

        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                PulseMetricCard(
                    title = "活跃连接",
                    value = state.connections.size.toString(),
                    helper = "查看实时连接与规则",
                    icon = Icons.Rounded.Hub,
                    onClick = onOpenConnections,
                    modifier = Modifier.weight(1f),
                )
                PulseMetricCard(
                    title = "核心内存",
                    value = state.traffic.memory,
                    helper = if (state.coreVersion.isNotBlank()) "mihomo ${state.coreVersion}" else "核心资源占用",
                    icon = Icons.Rounded.Memory,
                    modifier = Modifier.weight(1f),
                )
            }
        }

        val subscription = activeProfile?.subscription
        if (subscription != null && subscription.hasData) {
            item {
                SubscriptionProgressCard(
                    profileName = activeProfile.name,
                    subscription = subscription,
                    onClick = onOpenProfiles,
                )
            }
        }

        if (state.coreMessage.isNotBlank()) {
            item {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = PulseThemeTokens.colors.tonalBlock,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = state.coreMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = PulseThemeTokens.colors.mutedText,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun DashboardTopHeader(
    vpnRunning: Boolean,
    coreRestarting: Boolean,
    onRefresh: () -> Unit,
    onRestartCore: () -> Unit,
) {
    val palette = PulseThemeTokens.colors
    val dotColor by animateColorAsState(
        targetValue = if (vpnRunning) palette.success else palette.mutedText.copy(alpha = 0.5f),
        animationSpec = tween(220),
        label = "statusDot",
    )
    val badgeBg by animateColorAsState(
        targetValue = if (vpnRunning) palette.successContainer else palette.tonalBlock,
        animationSpec = tween(220),
        label = "statusBg",
    )
    val badgeFg by animateColorAsState(
        targetValue = if (vpnRunning) palette.success else palette.mutedText,
        animationSpec = tween(220),
        label = "statusFg",
    )

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = "Pulse",
            style = MaterialTheme.typography.headlineMedium,
            modifier = Modifier.weight(1f),
        )
        Surface(
            shape = CircleShape,
            color = badgeBg,
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(dotColor),
                )
                Text(
                    text = if (vpnRunning) "运行中" else "未连接",
                    style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                    color = badgeFg,
                )
            }
        }
        HeaderActionCircle(
            enabled = vpnRunning && !coreRestarting,
            onClick = onRestartCore,
        ) {
            if (coreRestarting) {
                CircularProgressIndicator(
                    modifier = Modifier.size(16.dp),
                    strokeWidth = 2.dp,
                )
            } else {
                Icon(
                    imageVector = Icons.Rounded.RestartAlt,
                    contentDescription = "重启核心",
                    modifier = Modifier.size(19.dp),
                    tint = if (vpnRunning) MaterialTheme.colorScheme.onSurface else palette.mutedText.copy(alpha = 0.45f),
                )
            }
        }
        HeaderActionCircle(
            enabled = vpnRunning,
            onClick = onRefresh,
        ) {
            Icon(
                imageVector = Icons.Rounded.Refresh,
                contentDescription = "刷新状态",
                modifier = Modifier.size(19.dp),
                tint = if (vpnRunning) MaterialTheme.colorScheme.onSurface else palette.mutedText.copy(alpha = 0.45f),
            )
        }
    }
}

@Composable
private fun HeaderActionCircle(
    enabled: Boolean,
    onClick: () -> Unit,
    content: @Composable () -> Unit,
) {
    Surface(
        shape = CircleShape,
        color = adaptiveCardColor(),
        border = androidx.compose.foundation.BorderStroke(1.dp, PulseThemeTokens.colors.cardBorder),
        modifier = Modifier
            .size(38.dp)
            .clip(CircleShape)
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Box(contentAlignment = Alignment.Center) {
            content()
        }
    }
}

@Composable
private fun RunStatusHeroCard(
    vpnRunning: Boolean,
    profileName: String,
    activeGroupLabel: String,
    activeNodeName: String,
    coreStatus: String,
    onToggleVpn: (Boolean) -> Unit,
    onOpenProfiles: () -> Unit,
    onOpenProxies: () -> Unit,
) {
    val palette = PulseThemeTokens.colors
    val buttonBg by animateColorAsState(
        targetValue = if (vpnRunning) palette.dangerContainer else MaterialTheme.colorScheme.primary,
        animationSpec = tween(220),
        label = "vpnBtnBg",
    )
    val buttonFg by animateColorAsState(
        targetValue = if (vpnRunning) palette.danger else MaterialTheme.colorScheme.onPrimary,
        animationSpec = tween(220),
        label = "vpnBtnFg",
    )
    val shieldBg by animateColorAsState(
        targetValue = if (vpnRunning) palette.successContainer else palette.tonalBlock,
        animationSpec = tween(220),
        label = "shieldBg",
    )
    val shieldFg by animateColorAsState(
        targetValue = if (vpnRunning) palette.success else palette.mutedText,
        animationSpec = tween(220),
        label = "shieldFg",
    )

    PulseCard(
        shape = RoundedCornerShape(26.dp),
        borderColor = if (vpnRunning) palette.success.copy(alpha = 0.28f) else palette.cardBorder,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(16.dp))
                        .background(shieldBg),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Shield,
                        contentDescription = null,
                        tint = shieldFg,
                        modifier = Modifier.size(26.dp),
                    )
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                ) {
                    Text(
                        text = if (vpnRunning) "代理已连接" else "代理未启动",
                        style = MaterialTheme.typography.titleLarge,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = coreStatus.ifBlank {
                            if (vpnRunning) "VPNService 正在接管网络流量" else "点击右侧按钮启动本地核心"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.mutedText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = buttonBg,
                    modifier = Modifier
                        .clip(RoundedCornerShape(16.dp))
                        .clickable { onToggleVpn(!vpnRunning) },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 11.dp),
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            imageVector = if (vpnRunning) Icons.Rounded.Stop else Icons.Rounded.PlayArrow,
                            contentDescription = null,
                            tint = buttonFg,
                            modifier = Modifier.size(20.dp),
                        )
                        Text(
                            text = if (vpnRunning) "停止" else "启动",
                            style = MaterialTheme.typography.labelLarge,
                            color = buttonFg,
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                HeroQuickTile(
                    icon = Icons.Rounded.Storage,
                    label = "当前订阅",
                    value = profileName,
                    onClick = onOpenProfiles,
                    modifier = Modifier.weight(1f),
                )
                HeroQuickTile(
                    icon = Icons.Rounded.Dns,
                    label = activeGroupLabel,
                    value = activeNodeName,
                    onClick = onOpenProxies,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun HeroQuickTile(
    icon: ImageVector,
    label: String,
    value: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = PulseThemeTokens.colors
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(palette.tonalBlock)
            .clickable(onClick = onClick)
            .padding(horizontal = 13.dp, vertical = 11.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Row(
            horizontalArrangement = Arrangement.spacedBy(5.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = palette.mutedText,
                modifier = Modifier.size(14.dp),
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = palette.mutedText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = palette.mutedText.copy(alpha = 0.65f),
                modifier = Modifier.size(14.dp),
            )
        }
        Text(
            text = value,
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * FlClash-inspired Network Speed card with dual tonal sparkline tiles (Download + Upload).
 */
@Composable
private fun FlTrafficCard(
    downloadSpeed: String,
    uploadSpeed: String,
    downloadTotal: String,
    uploadTotal: String,
    downloadPoints: List<Long>,
    uploadPoints: List<Long>,
) {
    val palette = PulseThemeTokens.colors
    PulseCard(shape = RoundedCornerShape(24.dp)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            PulseCardHeader(
                icon = Icons.Rounded.Speed,
                title = "网络速率",
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                SpeedSparklineTile(
                    title = "下载",
                    icon = Icons.Rounded.ArrowDownward,
                    speed = downloadSpeed,
                    total = downloadTotal,
                    points = downloadPoints,
                    accent = palette.downloadAccent,
                    modifier = Modifier.weight(1f),
                )
                SpeedSparklineTile(
                    title = "上传",
                    icon = Icons.Rounded.ArrowUpward,
                    speed = uploadSpeed,
                    total = uploadTotal,
                    points = uploadPoints,
                    accent = palette.uploadAccent,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun SpeedSparklineTile(
    title: String,
    icon: ImageVector,
    speed: String,
    total: String,
    points: List<Long>,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    val palette = PulseThemeTokens.colors
    Box(
        modifier = modifier
            .height(114.dp)
            .clip(RoundedCornerShape(18.dp))
            .background(palette.tonalBlock),
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxSize()
                .padding(top = 42.dp),
        ) {
            drawSmoothSparkline(points = points, color = accent)
        }
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 13.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = icon,
                        contentDescription = null,
                        tint = accent,
                        modifier = Modifier.size(14.dp),
                    )
                    Text(
                        text = title,
                        style = MaterialTheme.typography.labelMedium,
                        color = palette.mutedText,
                    )
                }
                Text(
                    text = speed,
                    style = MaterialTheme.typography.titleMedium.copy(
                        fontWeight = FontWeight.Bold,
                        fontFeatureSettings = "tnum",
                    ),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Text(
                text = "总计 $total",
                style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                color = palette.mutedText,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

private fun androidx.compose.ui.graphics.drawscope.DrawScope.drawSmoothSparkline(
    points: List<Long>,
    color: Color,
) {
    val w = size.width
    val h = size.height
    if (w <= 0f || h <= 0f) return
    val effectivePoints = if (points.size < 2) listOf(0L, 0L) else points
    val maxVal = effectivePoints.maxOrNull()?.coerceAtLeast(1L)?.toFloat() ?: 1f
    val stepX = w / (effectivePoints.size - 1).coerceAtLeast(1)
    val topPadding = h * 0.12f
    val bottomPadding = h * 0.08f
    val usableHeight = (h - topPadding - bottomPadding).coerceAtLeast(1f)

    val coords = effectivePoints.mapIndexed { index, value ->
        val x = stepX * index
        val ratio = (value.toFloat() / maxVal).coerceIn(0f, 1f)
        val y = (h - bottomPadding) - ratio * usableHeight
        x to y
    }

    val linePath = Path().apply {
        moveTo(coords.first().first, coords.first().second)
        for (i in 1 until coords.size) {
            val (prevX, prevY) = coords[i - 1]
            val (currX, currY) = coords[i]
            val midX = (prevX + currX) / 2f
            cubicTo(midX, prevY, midX, currY, currX, currY)
        }
    }

    val fillPath = Path().apply {
        addPath(linePath)
        lineTo(w, h)
        lineTo(0f, h)
        close()
    }

    drawPath(
        path = fillPath,
        brush = Brush.verticalGradient(
            colors = listOf(color.copy(alpha = 0.24f), color.copy(alpha = 0.01f)),
            startY = 0f,
            endY = h,
        ),
    )
    drawPath(
        path = linePath,
        color = color.copy(alpha = 0.78f),
        style = Stroke(
            width = 2.2.dp.toPx(),
            cap = StrokeCap.Round,
            join = StrokeJoin.Round,
        ),
    )
}

@Composable
private fun SubscriptionProgressCard(
    profileName: String,
    subscription: SubscriptionInfoItem,
    onClick: () -> Unit,
) {
    val palette = PulseThemeTokens.colors
    val progress = (subscription.percent / 100f).coerceIn(0f, 1f)
    val barColor = when {
        progress >= 0.92f -> palette.danger
        progress >= 0.78f -> palette.warning
        else -> MaterialTheme.colorScheme.primary
    }

    PulseCard(
        shape = RoundedCornerShape(24.dp),
        onClick = onClick,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            PulseCardHeader(
                icon = Icons.Rounded.DataUsage,
                title = "订阅流量 · $profileName",
            ) {
                if (subscription.expire.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(8.dp),
                        color = palette.tonalBlock,
                    ) {
                        Text(
                            text = subscription.expire,
                            style = MaterialTheme.typography.labelSmall,
                            color = palette.mutedText,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                        )
                    }
                }
            }
            if (subscription.total.isNotBlank()) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(8.dp)
                        .clip(CircleShape)
                        .background(palette.tonalBlock),
                ) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth(progress.coerceAtLeast(0.02f))
                            .height(8.dp)
                            .clip(CircleShape)
                            .background(barColor),
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "${subscription.used.ifBlank { "0 B" }} / ${subscription.total}",
                        style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "剩余 ${subscription.available.ifBlank { "-" }} (${"%.0f".format(subscription.percent)}%)",
                        style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                        color = palette.mutedText,
                    )
                }
            } else {
                Text(
                    text = "到期 ${subscription.expire.ifBlank { "未知" }}",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.mutedText,
                )
            }
        }
    }
}

private fun dashboardCoreStatus(state: PulseAppState): String {
    val version = when {
        state.coreVersion.isNotBlank() -> "mihomo ${state.coreVersion}"
        state.vpnRunning -> "正在读取核心版本"
        else -> ""
    }
    return listOf(state.coreStatus, version).filter { it.isNotBlank() }.joinToString(" · ")
}
