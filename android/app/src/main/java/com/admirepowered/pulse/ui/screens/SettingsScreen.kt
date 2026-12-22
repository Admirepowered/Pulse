package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ListAlt
import androidx.compose.material.icons.automirrored.rounded.ReceiptLong
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.AutoMode
import androidx.compose.material.icons.rounded.Backup
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudDone
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Image
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Inventory2
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Public
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.SystemUpdate
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material.icons.rounded.Upload
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.VpnKey
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.core.DEFAULT_DELAY_TEST_URL
import com.admirepowered.pulse.ui.AccessControlMode
import com.admirepowered.pulse.ui.BackgroundImageItem
import com.admirepowered.pulse.ui.CoreLogLevel
import com.admirepowered.pulse.ui.PulseAppState
import com.admirepowered.pulse.ui.ThemeMode
import com.admirepowered.pulse.ui.components.ConnectedSegmentedBar
import com.admirepowered.pulse.ui.components.PulseCard
import com.admirepowered.pulse.ui.components.PulseRow
import com.admirepowered.pulse.ui.components.PulseSectionDivider
import com.admirepowered.pulse.ui.components.PulseSectionTitle
import com.admirepowered.pulse.ui.components.PulseTonalIcon
import com.admirepowered.pulse.ui.components.SelectionBadge
import com.admirepowered.pulse.ui.components.ThemeModeChips
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens

@Composable
fun SettingsScreen(
    state: PulseAppState,
    onThemeChange: (ThemeMode) -> Unit,
    onAllowLanChange: (Boolean) -> Unit,
    onCoreLogLevelChange: (CoreLogLevel) -> Unit,
    onAutoStartVpnChange: (Boolean) -> Unit,
    onAutoUpdateProfilesChange: (Boolean) -> Unit,
    onProxyUpdateProfilesChange: (Boolean) -> Unit,
    onDelayTestUrlChange: (String) -> Unit,
    onUpdateExternalResources: () -> Unit,
    onCheckForUpdates: () -> Unit,
    onDownloadAndInstallUpdate: () -> Unit,
    onOpenUpdateRelease: () -> Unit,
    onDisableUpdateCheckChange: (Boolean) -> Unit,
    onWebDavEnabledChange: (Boolean) -> Unit,
    onWebDavUrlChange: (String) -> Unit,
    onWebDavUsernameChange: (String) -> Unit,
    onWebDavPasswordChange: (String) -> Unit,
    onUploadWebDavProfiles: () -> Unit,
    onDownloadWebDavProfiles: () -> Unit,
    onExportLocalBackup: () -> Unit,
    onImportLocalBackup: () -> Unit,
    onChooseBackground: () -> Unit,
    onClearBackground: () -> Unit,
    onSelectBackground: (String) -> Unit,
    onDeleteBackground: (String) -> Unit,
    onBackgroundOpacityChange: (Int) -> Unit,
    onBackgroundBlurChange: (Int) -> Unit,
    onRestartCore: () -> Unit,
    onOpenConnections: () -> Unit,
    onOpenRules: () -> Unit,
    onOpenProviders: () -> Unit,
    onOpenLogs: () -> Unit,
    onOpenAccessControl: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors
    val selectedAppCount = state.accessControlApps.count { it.selected }
    val selectedBackgroundName = state.backgrounds.firstOrNull { it.path == state.backgroundImageUri }?.name
    val coreVersionLabel = when {
        state.coreVersion.isNotBlank() -> state.coreVersion
        state.vpnRunning -> "正在读取核心版本"
        else -> "核心未运行"
    }

    var deletingBackground by remember { mutableStateOf<BackgroundImageItem?>(null) }
    var confirmImportBackup by remember { mutableStateOf(false) }
    var confirmRestoreWebDav by remember { mutableStateOf(false) }
    var confirmInstallUpdate by remember { mutableStateOf(false) }
    var showWebDavPassword by remember { mutableStateOf(false) }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var settingsQuery by rememberSaveable { mutableStateOf("") }
    val settingsKeyword = settingsQuery.trim().lowercase()

    fun settingsMatches(vararg texts: String): Boolean {
        return settingsKeyword.isBlank() || texts.any { it.lowercase().contains(settingsKeyword) }
    }

    fun copySetting(label: String, value: String) {
        clipboard.setText(AnnotatedString("$label: $value"))
        Toast.makeText(context, "$label 已复制", Toast.LENGTH_SHORT).show()
    }

    val showPages = settingsMatches("工具", "页面", "连接", "规则", "提供者", "日志", "快捷开关")
    val showAppearance = settingsMatches("外观", "主题", "深色", "浅色", "跟随系统", "背景", "图片", "透明度", "模糊")
    val showNetwork = settingsMatches("网络", "允许局域网", "启动时自动连接", "访问控制", "代理更新订阅", "自动更新订阅", "黑名单", "白名单")
    val showCore = settingsMatches("核心", "日志级别", "测速", "重启", "mihomo", "URL")
    val showSync = settingsMatches("同步", "备份", "WebDAV", "导出", "导入", "上传", "恢复", "密码")
    val showResources = settingsMatches("资源", "外部资源", "GeoSite", "GeoIP", "geoip.metadb", "GeoSite.dat")
    val showVersion = settingsMatches("版本", "更新", "Release", "APK", "Pulse Android", "mihomo core", "不自动检查更新")
    val hasSettingsMatch = listOf(
        showPages,
        showAppearance,
        showNetwork,
        showCore,
        showSync,
        showResources,
        showVersion,
    ).any { it }

    deletingBackground?.let { background ->
        AlertDialog(
            onDismissRequest = { deletingBackground = null },
            title = { Text("删除背景") },
            text = { Text("确定删除「${background.name}」吗？图片文件会从 Pulse 数据目录移除。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDeleteBackground(background.id)
                        deletingBackground = null
                    },
                ) {
                    Text("删除", color = palette.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { deletingBackground = null }) {
                    Text("取消")
                }
            },
        )
    }

    if (confirmImportBackup) {
        AlertDialog(
            onDismissRequest = { confirmImportBackup = false },
            title = { Text("导入备份") },
            text = { Text("导入本地备份会覆盖当前订阅、设置和自定义规则。确定继续吗？") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmImportBackup = false
                        onImportLocalBackup()
                    },
                ) {
                    Text("继续")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmImportBackup = false }) {
                    Text("取消")
                }
            },
        )
    }

    if (confirmRestoreWebDav) {
        AlertDialog(
            onDismissRequest = { confirmRestoreWebDav = false },
            title = { Text("恢复备份") },
            text = { Text("从 WebDAV 恢复会覆盖当前订阅、设置和自定义规则。确定继续吗？") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmRestoreWebDav = false
                        onDownloadWebDavProfiles()
                    },
                ) {
                    Text("恢复")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmRestoreWebDav = false }) {
                    Text("取消")
                }
            },
        )
    }

    if (confirmInstallUpdate) {
        AlertDialog(
            onDismissRequest = { confirmInstallUpdate = false },
            title = { Text("安装更新") },
            text = {
                Text("将下载并打开系统安装器安装 ${state.updateApkAssetName.ifBlank { "Pulse Android APK" }}。继续吗？")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmInstallUpdate = false
                        onDownloadAndInstallUpdate()
                    },
                ) {
                    Text("下载")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmInstallUpdate = false }) {
                    Text("取消")
                }
            },
        )
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp, vertical = 2.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "设置",
                    style = MaterialTheme.typography.headlineMedium,
                    modifier = Modifier.weight(1f),
                )
                IconButton(
                    onClick = {
                        if (searchOpen && settingsQuery.isNotBlank()) {
                            settingsQuery = ""
                        } else {
                            searchOpen = !searchOpen
                        }
                    },
                ) {
                    Icon(
                        imageVector = if (searchOpen) Icons.Rounded.Close else Icons.Rounded.Search,
                        contentDescription = "搜索设置项",
                    )
                }
            }
        }

        if (searchOpen || settingsQuery.isNotBlank()) {
            item {
                OutlinedTextField(
                    value = settingsQuery,
                    onValueChange = { settingsQuery = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        unfocusedContainerColor = adaptiveCardColor(),
                        focusedContainerColor = adaptiveCardColor(),
                        unfocusedBorderColor = palette.cardBorder,
                    ),
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(20.dp)) },
                    trailingIcon = {
                        if (settingsQuery.isNotBlank()) {
                            IconButton(onClick = { settingsQuery = "" }) {
                                Icon(Icons.Rounded.Close, contentDescription = "清空设置搜索", modifier = Modifier.size(18.dp))
                            }
                        }
                    },
                    placeholder = { Text("搜索设置项") },
                )
            }
        }

        if (!hasSettingsMatch) {
            item {
                Text(
                    text = "没有匹配的设置项",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.mutedText,
                    modifier = Modifier.padding(horizontal = 8.dp),
                )
            }
        }

        // Quick Tools 2x2 Grid (Connections, Rules, Providers, Logs)
        if (showPages) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    PulseSectionTitle("工具与监控")
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        QuickToolCard(
                            icon = Icons.Rounded.Hub,
                            title = "连接",
                            subtitle = "${state.connections.size} 活跃",
                            accent = MaterialTheme.colorScheme.primary,
                            onClick = onOpenConnections,
                            modifier = Modifier.weight(1f),
                        )
                        QuickToolCard(
                            icon = Icons.AutoMirrored.Rounded.ListAlt,
                            title = "规则",
                            subtitle = if (state.rules.isNotEmpty()) "${state.rules.size} 条规则" else "查看与自定义",
                            accent = palette.uploadAccent,
                            onClick = onOpenRules,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        QuickToolCard(
                            icon = Icons.Rounded.Inventory2,
                            title = "提供者",
                            subtitle = if (state.providers.isNotEmpty()) "${state.providers.size} 项资源" else "代理与规则集",
                            accent = palette.warning,
                            onClick = onOpenProviders,
                            modifier = Modifier.weight(1f),
                        )
                        QuickToolCard(
                            icon = Icons.AutoMirrored.Rounded.ReceiptLong,
                            title = "日志",
                            subtitle = if (state.logs.isNotEmpty()) "${state.logs.size} 条记录" else "运行与排错",
                            accent = palette.success,
                            onClick = onOpenLogs,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }
        }

        // Appearance
        if (showAppearance) {
            item {
                Column {
                    PulseSectionTitle("外观")
                    PulseCard(shape = RoundedCornerShape(22.dp)) {
                        Column(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                Text("主题模式", style = MaterialTheme.typography.titleMedium)
                                ThemeModeChips(selected = state.themeMode, onThemeChange = onThemeChange)
                            }
                            PulseSectionDivider()
                            PulseRow(
                                title = "自定义背景",
                                subtitle = if (state.backgroundImageUri.isBlank()) {
                                    "点击从相册选择背景图片"
                                } else {
                                    "当前: ${selectedBackgroundName ?: "自定义背景"}"
                                },
                                leading = {
                                    PulseTonalIcon(icon = Icons.Rounded.Image)
                                },
                                trailing = {
                                    if (state.backgroundImageUri.isNotBlank()) {
                                        TextButton(onClick = onClearBackground) {
                                            Text("清除")
                                        }
                                    } else {
                                        Icon(
                                            Icons.Rounded.ChevronRight,
                                            contentDescription = null,
                                            tint = palette.mutedText,
                                        )
                                    }
                                },
                                modifier = Modifier.clickable(onClick = onChooseBackground),
                            )
                            if (state.backgrounds.isNotEmpty()) {
                                state.backgrounds.forEach { background ->
                                    val isCurrent = background.path == state.backgroundImageUri
                                    PulseSectionDivider()
                                    PulseRow(
                                        title = background.name,
                                        subtitle = if (isCurrent) "当前使用中" else "点击切换",
                                        modifier = Modifier.clickable { onSelectBackground(background.id) },
                                        trailing = {
                                            Row(
                                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                            ) {
                                                if (isCurrent) {
                                                    SelectionBadge(size = 20.dp)
                                                }
                                                IconButton(
                                                    onClick = { deletingBackground = background },
                                                    modifier = Modifier.size(34.dp),
                                                ) {
                                                    Icon(
                                                        Icons.Rounded.DeleteOutline,
                                                        contentDescription = "删除背景",
                                                        tint = palette.danger,
                                                        modifier = Modifier.size(19.dp),
                                                    )
                                                }
                                            }
                                        },
                                    )
                                }
                            }
                            if (state.backgroundImageUri.isNotBlank()) {
                                PulseSectionDivider()
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 16.dp, vertical = 12.dp),
                                    verticalArrangement = Arrangement.spacedBy(4.dp),
                                ) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text("背景强度", style = MaterialTheme.typography.labelLarge)
                                        Text(
                                            "${state.backgroundOpacityPercent}%",
                                            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                            color = palette.mutedText,
                                        )
                                    }
                                    Slider(
                                        value = state.backgroundOpacityPercent.toFloat(),
                                        onValueChange = { onBackgroundOpacityChange(it.toInt()) },
                                        valueRange = 0f..60f,
                                        steps = 11,
                                    )
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text("背景模糊", style = MaterialTheme.typography.labelLarge)
                                        Text(
                                            "${state.backgroundBlurDp} dp",
                                            style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                            color = palette.mutedText,
                                        )
                                    }
                                    Slider(
                                        value = state.backgroundBlurDp.toFloat(),
                                        onValueChange = { onBackgroundBlurChange(it.toInt()) },
                                        valueRange = 0f..40f,
                                        steps = 39,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        // Network & Routing
        if (showNetwork) {
            item {
                Column {
                    PulseSectionTitle("网络与代理")
                    PulseCard(shape = RoundedCornerShape(22.dp)) {
                        PulseRow(
                            title = "访问控制",
                            subtitle = accessControlSubtitle(state.accessControlMode, selectedAppCount),
                            leading = { PulseTonalIcon(icon = Icons.Rounded.Apps) },
                            trailing = {
                                Icon(Icons.Rounded.ChevronRight, contentDescription = null, tint = palette.mutedText)
                            },
                            modifier = Modifier.clickable(onClick = onOpenAccessControl),
                        )
                        PulseSectionDivider()
                        PulseRow(
                            title = "启动时自动连接",
                            subtitle = "打开 Pulse 时自动启动 VPN",
                            leading = { PulseTonalIcon(icon = Icons.Rounded.VpnKey) },
                            trailing = {
                                Switch(
                                    checked = state.autoStartVpn,
                                    onCheckedChange = onAutoStartVpnChange,
                                )
                            },
                            modifier = Modifier.clickable { onAutoStartVpnChange(!state.autoStartVpn) },
                        )
                        PulseSectionDivider()
                        PulseRow(
                            title = "允许局域网连接",
                            subtitle = "允许同网段设备通过本机代理入口转发",
                            leading = { PulseTonalIcon(icon = Icons.Rounded.Lan) },
                            trailing = {
                                Switch(
                                    checked = state.allowLan,
                                    onCheckedChange = onAllowLanChange,
                                )
                            },
                            modifier = Modifier.clickable { onAllowLanChange(!state.allowLan) },
                        )
                        PulseSectionDivider()
                        PulseRow(
                            title = "代理更新订阅",
                            subtitle = "VPN 运行时优先走本地代理，失败自动直连",
                            leading = { PulseTonalIcon(icon = Icons.Rounded.Public) },
                            trailing = {
                                Switch(
                                    checked = state.proxyUpdateProfiles,
                                    onCheckedChange = onProxyUpdateProfilesChange,
                                )
                            },
                            modifier = Modifier.clickable { onProxyUpdateProfilesChange(!state.proxyUpdateProfiles) },
                        )
                        PulseSectionDivider()
                        PulseRow(
                            title = "按间隔自动更新订阅",
                            subtitle = "启动时自动刷新已到期的订阅配置",
                            leading = { PulseTonalIcon(icon = Icons.Rounded.AutoMode) },
                            trailing = {
                                Switch(
                                    checked = state.autoUpdateProfiles,
                                    onCheckedChange = onAutoUpdateProfilesChange,
                                )
                            },
                            modifier = Modifier.clickable { onAutoUpdateProfilesChange(!state.autoUpdateProfiles) },
                        )
                    }
                }
            }
        }

        // Core & Speed Test
        if (showCore) {
            item {
                Column {
                    PulseSectionTitle("核心与测速")
                    PulseCard(shape = RoundedCornerShape(22.dp)) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Rounded.Terminal, contentDescription = null, modifier = Modifier.size(18.dp), tint = palette.mutedText)
                                Text("核心日志级别", style = MaterialTheme.typography.titleMedium)
                            }
                            ConnectedSegmentedBar(
                                items = CoreLogLevel.entries,
                                selected = state.coreLogLevel,
                                onSelect = onCoreLogLevelChange,
                                labelOf = { it.label },
                            )
                        }
                        PulseSectionDivider()
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(18.dp), tint = palette.mutedText)
                                    Text("测速 URL", style = MaterialTheme.typography.titleMedium)
                                }
                                TextButton(
                                    onClick = { onDelayTestUrlChange(DEFAULT_DELAY_TEST_URL) },
                                    enabled = state.delayTestUrl != DEFAULT_DELAY_TEST_URL,
                                ) {
                                    Text("恢复默认")
                                }
                            }
                            OutlinedTextField(
                                value = state.delayTestUrl,
                                onValueChange = onDelayTestUrlChange,
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                shape = RoundedCornerShape(14.dp),
                                placeholder = { Text(DEFAULT_DELAY_TEST_URL) },
                                trailingIcon = {
                                    if (state.delayTestUrl.isNotBlank()) {
                                        IconButton(onClick = { onDelayTestUrlChange("") }) {
                                            Icon(Icons.Rounded.Close, contentDescription = "清空", modifier = Modifier.size(18.dp))
                                        }
                                    }
                                },
                            )
                        }
                        PulseSectionDivider()
                        PulseRow(
                            title = "重启核心",
                            subtitle = state.coreMessage.ifBlank {
                                if (state.vpnRunning) "重新启动 mihomo 并加载当前配置" else "请先启动 Pulse VPN"
                            },
                            leading = { PulseTonalIcon(icon = Icons.Rounded.RestartAlt) },
                            trailing = {
                                if (state.coreRestarting) {
                                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                                }
                            },
                            modifier = Modifier.clickable(
                                enabled = state.vpnRunning && !state.coreRestarting,
                                onClick = onRestartCore,
                            ),
                        )
                    }
                }
            }
        }

        // Backup & Sync
        if (showSync) {
            item {
                Column {
                    PulseSectionTitle("备份与同步")
                    PulseCard(shape = RoundedCornerShape(22.dp)) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Rounded.Backup, contentDescription = null, modifier = Modifier.size(18.dp), tint = palette.mutedText)
                                Text("本地备份", style = MaterialTheme.typography.titleMedium)
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                FilledTonalButton(
                                    onClick = onExportLocalBackup,
                                    enabled = !state.syncingWebDav,
                                    shape = RoundedCornerShape(14.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Icon(Icons.Rounded.Upload, contentDescription = null, modifier = Modifier.size(17.dp))
                                    Text("导出备份", modifier = Modifier.padding(start = 6.dp))
                                }
                                FilledTonalButton(
                                    onClick = { confirmImportBackup = true },
                                    enabled = !state.syncingWebDav,
                                    shape = RoundedCornerShape(14.dp),
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Icon(Icons.Rounded.Download, contentDescription = null, modifier = Modifier.size(17.dp))
                                    Text("导入备份", modifier = Modifier.padding(start = 6.dp))
                                }
                            }
                        }
                        PulseSectionDivider()
                        PulseRow(
                            title = "WebDAV 云同步",
                            subtitle = state.webDavMessage.ifBlank { "同步订阅、设置与自定义规则" },
                            leading = { PulseTonalIcon(icon = Icons.Rounded.CloudSync) },
                            trailing = {
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    if (state.webDavMessage.isNotBlank()) {
                                        IconButton(
                                            onClick = { copySetting("WebDAV", state.webDavMessage) },
                                            modifier = Modifier.size(34.dp),
                                        ) {
                                            Icon(Icons.Rounded.ContentCopy, contentDescription = "复制状态", modifier = Modifier.size(18.dp))
                                        }
                                    }
                                    Switch(
                                        checked = state.webDavEnabled,
                                        onCheckedChange = onWebDavEnabledChange,
                                    )
                                }
                            },
                            modifier = Modifier.clickable { onWebDavEnabledChange(!state.webDavEnabled) },
                        )
                        AnimatedVisibility(visible = state.webDavEnabled) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                OutlinedTextField(
                                    value = state.webDavUrl,
                                    onValueChange = onWebDavUrlChange,
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true,
                                    shape = RoundedCornerShape(14.dp),
                                    label = { Text("WebDAV URL") },
                                    placeholder = { Text("https://example.com/dav/") },
                                    trailingIcon = {
                                        if (state.webDavUrl.isNotBlank()) {
                                            IconButton(onClick = { onWebDavUrlChange("") }) {
                                                Icon(Icons.Rounded.Close, contentDescription = "清空", modifier = Modifier.size(18.dp))
                                            }
                                        }
                                    },
                                )
                                OutlinedTextField(
                                    value = state.webDavUsername,
                                    onValueChange = onWebDavUsernameChange,
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true,
                                    shape = RoundedCornerShape(14.dp),
                                    label = { Text("用户名") },
                                    trailingIcon = {
                                        if (state.webDavUsername.isNotBlank()) {
                                            IconButton(onClick = { onWebDavUsernameChange("") }) {
                                                Icon(Icons.Rounded.Close, contentDescription = "清空", modifier = Modifier.size(18.dp))
                                            }
                                        }
                                    },
                                )
                                OutlinedTextField(
                                    value = state.webDavPassword,
                                    onValueChange = onWebDavPasswordChange,
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true,
                                    shape = RoundedCornerShape(14.dp),
                                    label = { Text("密码") },
                                    visualTransformation = if (showWebDavPassword) {
                                        VisualTransformation.None
                                    } else {
                                        PasswordVisualTransformation()
                                    },
                                    trailingIcon = {
                                        IconButton(onClick = { showWebDavPassword = !showWebDavPassword }) {
                                            Icon(
                                                if (showWebDavPassword) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                contentDescription = if (showWebDavPassword) "隐藏密码" else "显示密码",
                                                modifier = Modifier.size(19.dp),
                                            )
                                        }
                                    },
                                )
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                ) {
                                    Button(
                                        onClick = onUploadWebDavProfiles,
                                        enabled = state.webDavUrl.isNotBlank() && !state.syncingWebDav,
                                        shape = RoundedCornerShape(14.dp),
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Text("上传备份")
                                    }
                                    FilledTonalButton(
                                        onClick = { confirmRestoreWebDav = true },
                                        enabled = state.webDavUrl.isNotBlank() && !state.syncingWebDav,
                                        shape = RoundedCornerShape(14.dp),
                                        modifier = Modifier.weight(1f),
                                    ) {
                                        Text("恢复备份")
                                    }
                                }
                                if (state.syncingWebDav) {
                                    Row(
                                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                                        Text(
                                            state.webDavMessage.ifBlank { "正在处理备份..." },
                                            style = MaterialTheme.typography.bodySmall,
                                            color = palette.mutedText,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // External Geo Resources
        if (showResources) {
            item {
                Column {
                    PulseSectionTitle("地理数据库")
                    PulseCard(shape = RoundedCornerShape(22.dp)) {
                        PulseRow(
                            title = "更新外部资源",
                            subtitle = state.externalResourceMessage.ifBlank { "更新 GeoSite.dat 和 geoip.metadb" },
                            leading = { PulseTonalIcon(icon = Icons.Rounded.Refresh) },
                            trailing = {
                                if (state.updatingExternalResources) {
                                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                                }
                            },
                            modifier = Modifier.clickable(
                                enabled = !state.updatingExternalResources,
                                onClick = onUpdateExternalResources,
                            ),
                        )
                        state.externalResources.forEach { resource ->
                            PulseSectionDivider()
                            val resourceStatus = if (resource.ready) "已就绪 · ${resource.status}" else resource.status
                            PulseRow(
                                title = resource.name,
                                subtitle = resourceStatus,
                                trailing = {
                                    Surface(
                                        shape = CircleShape,
                                        color = if (resource.ready) palette.successContainer else palette.warningContainer,
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(horizontal = 9.dp, vertical = 4.dp),
                                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Icon(
                                                imageVector = if (resource.ready) Icons.Rounded.CheckCircle else Icons.Rounded.CloudDone,
                                                contentDescription = null,
                                                tint = if (resource.ready) palette.success else palette.warning,
                                                modifier = Modifier.size(13.dp),
                                            )
                                            Text(
                                                text = if (resource.ready) "已就绪" else "待更新",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = if (resource.ready) palette.success else palette.warning,
                                            )
                                        }
                                    }
                                },
                                modifier = Modifier.clickable { copySetting(resource.name, resourceStatus) },
                            )
                        }
                    }
                }
            }
        }

        // About & Updates
        if (showVersion) {
            item {
                Column {
                    PulseSectionTitle("关于与更新")
                    PulseCard(shape = RoundedCornerShape(22.dp)) {
                        PulseRow(
                            title = "Pulse Android",
                            subtitle = state.appVersion.ifBlank { "未知版本" },
                            leading = { PulseTonalIcon(icon = Icons.Rounded.Info) },
                            modifier = Modifier.clickable {
                                copySetting("Pulse Android", state.appVersion.ifBlank { "未知版本" })
                            },
                        )
                        PulseSectionDivider()
                        PulseRow(
                            title = "mihomo core",
                            subtitle = coreVersionLabel,
                            leading = { PulseTonalIcon(icon = Icons.Rounded.Memory) },
                            modifier = Modifier.clickable {
                                copySetting("mihomo core", coreVersionLabel)
                            },
                        )
                        PulseSectionDivider()
                        PulseRow(
                            title = if (state.updateAvailable) "发现新版本" else "检查更新",
                            subtitle = state.updateMessage.ifBlank { "检查 GitHub Release 中的最新版本" },
                            leading = {
                                PulseTonalIcon(
                                    icon = Icons.Rounded.SystemUpdate,
                                    tint = if (state.updateAvailable) palette.success else MaterialTheme.colorScheme.primary,
                                    containerColor = if (state.updateAvailable) {
                                        palette.successContainer
                                    } else {
                                        MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)
                                    },
                                )
                            },
                            trailing = {
                                if (state.checkingUpdate || state.downloadingUpdate) {
                                    CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                                } else if (state.updateAvailable) {
                                    Surface(
                                        shape = CircleShape,
                                        color = palette.successContainer,
                                    ) {
                                        Text(
                                            text = "更新",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = palette.success,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                        )
                                    }
                                }
                            },
                            modifier = Modifier.clickable(
                                enabled = !state.checkingUpdate && !state.downloadingUpdate,
                                onClick = {
                                    if (state.updateAvailable && state.updateApkAssetUrl.isNotBlank()) {
                                        confirmInstallUpdate = true
                                    } else if (state.updateAvailable && state.updateReleaseUrl.isNotBlank()) {
                                        onOpenUpdateRelease()
                                    } else {
                                        onCheckForUpdates()
                                    }
                                },
                            ),
                        )
                        PulseSectionDivider()
                        PulseRow(
                            title = "关闭启动自动检查更新",
                            subtitle = "开启后启动时不再自动查询更新，仍可手动检查",
                            leading = { PulseTonalIcon(icon = Icons.Rounded.Security) },
                            trailing = {
                                Switch(
                                    checked = state.disableUpdateCheck,
                                    onCheckedChange = onDisableUpdateCheckChange,
                                )
                            },
                            modifier = Modifier.clickable { onDisableUpdateCheckChange(!state.disableUpdateCheck) },
                        )
                    }
                }
            }
        }

        item {
            Text(
                text = "可在系统下拉快捷设置中添加 Pulse 磁贴以一键开关代理。Android 版通过 VpnService 接管流量。",
                style = MaterialTheme.typography.bodySmall,
                color = palette.mutedText,
                modifier = Modifier.padding(horizontal = 6.dp),
            )
        }
    }
}

@Composable
private fun QuickToolCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    accent: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    PulseCard(
        modifier = modifier,
        shape = RoundedCornerShape(20.dp),
        onClick = onClick,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 13.dp),
            horizontalArrangement = Arrangement.spacedBy(11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(accent.copy(alpha = 0.14f)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = accent,
                    modifier = Modifier.size(20.dp),
                )
            }
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.labelSmall,
                    color = PulseThemeTokens.colors.mutedText,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

private fun accessControlSubtitle(mode: AccessControlMode, selectedAppCount: Int): String {
    return when (mode) {
        AccessControlMode.Off -> "不限制应用"
        AccessControlMode.Include -> "白名单 · 已选 $selectedAppCount 个应用"
        AccessControlMode.Exclude -> "黑名单 · 已选 $selectedAppCount 个应用"
    }
}
