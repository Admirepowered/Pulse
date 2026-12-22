package com.admirepowered.pulse.ui.screens

import android.graphics.Bitmap
import android.graphics.Canvas as AndroidCanvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.ClearAll
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DoNotDisturbOff
import androidx.compose.material.icons.rounded.DoneAll
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.SwapHoriz
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.AccessControlMode
import com.admirepowered.pulse.ui.AppAccessItem
import com.admirepowered.pulse.ui.components.CircularSelectIndicator
import com.admirepowered.pulse.ui.components.ConnectedSegmentedBar
import com.admirepowered.pulse.ui.components.PulseActionPill
import com.admirepowered.pulse.ui.components.PulseBadgePill
import com.admirepowered.pulse.ui.components.PulseCard
import com.admirepowered.pulse.ui.components.PulseCollapsibleSearchBar
import com.admirepowered.pulse.ui.components.PulseEmptyStateCard
import com.admirepowered.pulse.ui.components.PulseSubScreenHeader
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun AccessControlScreen(
    mode: AccessControlMode,
    apps: List<AppAccessItem>,
    onModeChange: (AccessControlMode) -> Unit,
    onToggleApp: (String) -> Unit,
    onSelectApps: (Set<String>, Boolean) -> Unit,
    onInvertSelection: (Set<String>) -> Unit,
    onShare: (String) -> Unit,
    onExportFile: (String) -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val clipboardManager = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors

    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var appKindFilter by rememberSaveable { mutableStateOf(AppKindFilter.User) }
    var moreMenuExpanded by remember { mutableStateOf(false) }

    val selectedCount = remember(apps) { apps.count { it.selected } }
    val selectedApps = remember(apps) { apps.filter { it.selected } }
    val modeDescription = when (mode) {
        AccessControlMode.Off -> "当前不限制任何应用；勾选记录会保留，开启白名单/黑名单后立即生效。"
        AccessControlMode.Include -> "白名单模式：仅代理下方已勾选的应用流量。"
        AccessControlMode.Exclude -> "黑名单模式：下方已勾选的应用将绕过代理直连。"
    }
    val queryMatchedApps = remember(apps, query) {
        val keyword = query.trim().lowercase()
        apps.filter { app ->
            keyword.isBlank() ||
                app.label.lowercase().contains(keyword) ||
                app.packageName.lowercase().contains(keyword)
        }
    }
    val userCount = remember(queryMatchedApps) { queryMatchedApps.count { !it.systemApp } }
    val systemCount = remember(queryMatchedApps) { queryMatchedApps.count { it.systemApp } }
    val filteredApps = remember(queryMatchedApps, appKindFilter) {
        queryMatchedApps.filter { app -> appKindFilter.matches(app) }
    }
    val filteredPackageNames = remember(filteredApps) {
        filteredApps.map { it.packageName }.toSet()
    }
    val anyFilteredSelected = remember(filteredApps) { filteredApps.any { it.selected } }
    val allFilteredSelected = remember(filteredApps) {
        filteredApps.isNotEmpty() && filteredApps.all { it.selected }
    }
    val currentListText = remember(mode, filteredApps) {
        filteredApps.toAccessControlText("Pulse 访问控制 - 当前列表", mode)
    }
    val selectedListText = remember(mode, selectedApps) {
        selectedApps.toAccessControlText("Pulse 访问控制 - 已选应用", mode)
    }

    val orderedModes = remember {
        listOf(AccessControlMode.Exclude, AccessControlMode.Include, AccessControlMode.Off)
    }

    Column(modifier = modifier.fillMaxSize()) {
        PulseSubScreenHeader(
            title = "访问控制",
            subtitle = "已选择 $selectedCount / ${apps.size} 个应用",
            onBack = onBack,
        ) {
            IconButton(
                onClick = {
                    if (searchOpen && query.isNotBlank()) query = "" else searchOpen = !searchOpen
                },
            ) {
                Icon(
                    imageVector = if (searchOpen) Icons.Rounded.Close else Icons.Rounded.Search,
                    contentDescription = "搜索应用",
                )
            }
            Box {
                IconButton(onClick = { moreMenuExpanded = true }) {
                    Icon(Icons.Rounded.MoreVert, contentDescription = "更多操作")
                }
                DropdownMenu(
                    expanded = moreMenuExpanded,
                    onDismissRequest = { moreMenuExpanded = false },
                ) {
                    DropdownMenuItem(
                        text = { Text("复制当前列表") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        enabled = filteredApps.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            clipboardManager.setText(AnnotatedString(currentListText))
                            Toast.makeText(context, "当前列表已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("分享当前列表") },
                        leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                        enabled = filteredApps.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            onShare(currentListText)
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("导出当前列表") },
                        leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
                        enabled = filteredApps.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            onExportFile(currentListText)
                        },
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text("复制已选应用 ($selectedCount)") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        enabled = selectedApps.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            clipboardManager.setText(AnnotatedString(selectedListText))
                            Toast.makeText(context, "已选应用已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("分享已选应用") },
                        leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                        enabled = selectedApps.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            onShare(selectedListText)
                        },
                    )
                }
            }
        }

        PulseCollapsibleSearchBar(
            visible = searchOpen,
            query = query,
            onQueryChange = { query = it },
            placeholder = "搜索应用名称或包名",
        )

        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // Mode Card
            item {
                PulseCard(shape = RoundedCornerShape(22.dp)) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        ConnectedSegmentedBar(
                            items = orderedModes,
                            selected = mode,
                            onSelect = onModeChange,
                            labelOf = { item ->
                                when (item) {
                                    AccessControlMode.Exclude -> "黑名单"
                                    AccessControlMode.Include -> "白名单"
                                    AccessControlMode.Off -> "关闭"
                                }
                            },
                            iconOf = { item ->
                                when (item) {
                                    AccessControlMode.Exclude -> Icons.Rounded.Block
                                    AccessControlMode.Include -> Icons.Rounded.VerifiedUser
                                    AccessControlMode.Off -> Icons.Rounded.DoNotDisturbOff
                                }
                            },
                        )
                        Text(
                            text = modeDescription,
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.mutedText,
                        )
                    }
                }
            }

            // App Kind Switcher + Modern Batch Actions Card
            item {
                PulseCard(shape = RoundedCornerShape(22.dp)) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        ConnectedSegmentedBar(
                            items = AppKindFilter.entries,
                            selected = appKindFilter,
                            onSelect = { appKindFilter = it },
                            labelOf = { kind ->
                                when (kind) {
                                    AppKindFilter.User -> "用户应用 ($userCount)"
                                    AppKindFilter.System -> "系统应用 ($systemCount)"
                                }
                            },
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            PulseActionPill(
                                label = "全选",
                                icon = Icons.Rounded.DoneAll,
                                enabled = filteredApps.isNotEmpty() && !allFilteredSelected,
                                containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                                contentColor = MaterialTheme.colorScheme.primary,
                                onClick = { onSelectApps(filteredPackageNames, true) },
                                modifier = Modifier.weight(1f),
                            )
                            PulseActionPill(
                                label = "反选",
                                icon = Icons.Rounded.SwapHoriz,
                                enabled = filteredApps.isNotEmpty(),
                                containerColor = palette.tonalBlock,
                                contentColor = MaterialTheme.colorScheme.onSurface,
                                onClick = { onInvertSelection(filteredPackageNames) },
                                modifier = Modifier.weight(1f),
                            )
                            PulseActionPill(
                                label = "清空",
                                icon = Icons.Rounded.ClearAll,
                                enabled = anyFilteredSelected,
                                containerColor = palette.dangerContainer,
                                contentColor = palette.danger,
                                onClick = { onSelectApps(filteredPackageNames, false) },
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                }
            }

            if (filteredApps.isEmpty()) {
                item {
                    PulseEmptyStateCard(
                        title = if (query.isBlank()) "没有可选择的应用" else "没有匹配的应用",
                        subtitle = if (query.isNotBlank()) "请尝试更换关键词" else null,
                    )
                }
            }

            items(filteredApps, key = { it.packageName }) { app ->
                var appMenuExpanded by remember(app.packageName) { mutableStateOf(false) }
                val cardBg = if (app.selected) {
                    MaterialTheme.colorScheme.primary.copy(alpha = 0.09f)
                } else {
                    adaptiveCardColor()
                }
                val borderColor = if (app.selected) {
                    MaterialTheme.colorScheme.primary.copy(alpha = 0.52f)
                } else {
                    palette.cardBorder
                }

                Box {
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = cardBg,
                        border = BorderStroke(if (app.selected) 1.3.dp else 1.dp, borderColor),
                        shadowElevation = if (PulseThemeTokens.hasCustomBackground || app.selected) 0.dp else 1.dp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(18.dp))
                            .combinedClickable(
                                onClick = { onToggleApp(app.packageName) },
                                onLongClick = { appMenuExpanded = true },
                            ),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            AppIcon(packageName = app.packageName, label = app.label)
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = app.label,
                                        style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                        color = if (app.selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f, fill = false),
                                    )
                                    if (app.systemApp) {
                                        PulseBadgePill(text = "系统")
                                    }
                                }
                                Text(
                                    text = app.packageName,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = palette.mutedText,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            CircularSelectIndicator(selected = app.selected)
                        }
                    }

                    DropdownMenu(
                        expanded = appMenuExpanded,
                        onDismissRequest = { appMenuExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text(if (app.selected) "取消选中" else "选中应用") },
                            leadingIcon = {
                                Icon(
                                    if (app.selected) Icons.Rounded.Close else Icons.Rounded.DoneAll,
                                    contentDescription = null,
                                )
                            },
                            onClick = {
                                appMenuExpanded = false
                                onSelectApps(setOf(app.packageName), !app.selected)
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("复制应用信息") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                appMenuExpanded = false
                                clipboardManager.setText(AnnotatedString(app.toAccessControlLine()))
                                Toast.makeText(context, "应用信息已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("复制包名") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                appMenuExpanded = false
                                clipboardManager.setText(AnnotatedString(app.packageName))
                                Toast.makeText(context, "应用包名已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                    }
                }
            }
        }
    }
}

private enum class AppKindFilter {
    User,
    System,
}

private fun AppKindFilter.matches(app: AppAccessItem): Boolean {
    return when (this) {
        AppKindFilter.User -> !app.systemApp
        AppKindFilter.System -> app.systemApp
    }
}

@Composable
private fun AppIcon(packageName: String, label: String) {
    val context = LocalContext.current
    val image = remember(packageName) {
        runCatching {
            context.packageManager.getApplicationIcon(packageName).toImageBitmap()
        }.getOrNull()
    }
    if (image != null) {
        Image(
            bitmap = image,
            contentDescription = "$label 图标",
            modifier = Modifier
                .size(42.dp)
                .clip(RoundedCornerShape(11.dp)),
        )
    }
}

private fun Drawable.toImageBitmap(): ImageBitmap {
    if (this is BitmapDrawable && bitmap != null) {
        return bitmap.asImageBitmap()
    }
    val width = intrinsicWidth.takeIf { it > 0 } ?: 48
    val height = intrinsicHeight.takeIf { it > 0 } ?: 48
    val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
    val canvas = AndroidCanvas(bitmap)
    setBounds(0, 0, canvas.width, canvas.height)
    draw(canvas)
    return bitmap.asImageBitmap()
}

private fun List<AppAccessItem>.toAccessControlText(title: String, mode: AccessControlMode): String {
    val appList = this
    return buildString {
        appendLine(title)
        appendLine("模式: ${mode.label}")
        appendLine("数量: ${appList.size}")
        appList.forEach { app ->
            appendLine(app.toAccessControlLine())
        }
    }.trimEnd()
}

private fun AppAccessItem.toAccessControlLine(): String {
    val kind = if (systemApp) "系统应用" else "用户应用"
    return "${if (selected) "[x]" else "[ ]"} $label\t$kind\t$packageName"
}
