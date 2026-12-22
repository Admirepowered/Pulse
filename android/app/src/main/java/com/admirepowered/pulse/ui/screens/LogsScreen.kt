package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.FilterAlt
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.LogItem
import com.admirepowered.pulse.ui.components.PulseBadgePill
import com.admirepowered.pulse.ui.components.PulseCollapsibleSearchBar
import com.admirepowered.pulse.ui.components.PulseEmptyStateCard
import com.admirepowered.pulse.ui.components.PulseFilterPill
import com.admirepowered.pulse.ui.components.PulseSubScreenHeader
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens
import kotlinx.coroutines.delay

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun LogsScreen(
    logs: List<LogItem>,
    message: String,
    onRefresh: () -> Unit,
    onClear: () -> Unit,
    onShare: (String) -> Unit,
    onExportFile: (String) -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var selectedLevel by rememberSaveable { mutableStateOf("全部") }
    var selectedSource by rememberSaveable { mutableStateOf("全部来源") }
    var newestFirst by rememberSaveable { mutableStateOf(true) }
    var autoRefresh by rememberSaveable { mutableStateOf(false) }
    var confirmClear by remember { mutableStateOf(false) }
    var moreMenuExpanded by remember { mutableStateOf(false) }

    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors

    val levels = remember(logs) {
        listOf("全部") + logs.map { it.level }.filter { it.isNotBlank() }.distinct().sorted()
    }
    val sources = remember(logs) {
        listOf("全部来源") + logs.map { it.source.ifBlank { "未知来源" } }.distinct().sorted()
    }
    val queryMatched = remember(logs, query) {
        val keyword = query.trim().lowercase()
        logs.filter { item ->
            keyword.isBlank() || listOf(item.time, item.level, item.source, item.message)
                .any { it.lowercase().contains(keyword) }
        }
    }
    val filteredLogs = remember(queryMatched, selectedLevel, selectedSource, newestFirst) {
        val list = queryMatched.filter { item ->
            (selectedLevel == "全部" || item.level == selectedLevel) &&
                (selectedSource == "全部来源" || item.source.ifBlank { "未知来源" } == selectedSource)
        }
        if (newestFirst) list else list.reversed()
    }

    LaunchedEffect(autoRefresh) {
        while (autoRefresh) {
            delay(2_000)
            onRefresh()
        }
    }

    if (confirmClear) {
        AlertDialog(
            onDismissRequest = { confirmClear = false },
            title = { Text("清空日志") },
            text = { Text("确定清空当前日志吗？这会移除 Pulse 本地日志记录。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmClear = false
                        onClear()
                    },
                ) {
                    Text("清空", color = palette.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmClear = false }) { Text("取消") }
            },
        )
    }

    Column(modifier = modifier.fillMaxSize()) {
        PulseSubScreenHeader(
            title = "日志",
            badge = "${filteredLogs.size}/${logs.size}",
            onBack = onBack,
        ) {
            Surface(
                shape = CircleShape,
                color = if (autoRefresh) palette.successContainer else palette.tonalBlock,
                modifier = Modifier
                    .clip(CircleShape)
                    .clickable { autoRefresh = !autoRefresh },
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(3.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(
                        imageVector = if (autoRefresh) Icons.Rounded.Pause else Icons.Rounded.PlayArrow,
                        contentDescription = null,
                        tint = if (autoRefresh) palette.success else palette.mutedText,
                        modifier = Modifier.size(15.dp),
                    )
                    Text(
                        text = if (autoRefresh) "实时" else "暂停",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (autoRefresh) palette.success else palette.mutedText,
                    )
                }
            }
            IconButton(
                onClick = {
                    if (searchOpen && query.isNotBlank()) query = "" else searchOpen = !searchOpen
                },
            ) {
                Icon(
                    imageVector = if (searchOpen) Icons.Rounded.Close else Icons.Rounded.Search,
                    contentDescription = "搜索日志",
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
                        text = { Text("刷新日志") },
                        leadingIcon = { Icon(Icons.Rounded.Refresh, contentDescription = null) },
                        onClick = {
                            moreMenuExpanded = false
                            onRefresh()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text(if (newestFirst) "倒序显示 (最新优先)" else "正序显示") },
                        trailingIcon = { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp)) },
                        onClick = {
                            newestFirst = !newestFirst
                            moreMenuExpanded = false
                        },
                    )
                    if (sources.size > 2) {
                        HorizontalDivider()
                        sources.forEach { source ->
                            DropdownMenuItem(
                                text = { Text("来源: $source") },
                                trailingIcon = {
                                    if (selectedSource == source) {
                                        Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                                    }
                                },
                                onClick = {
                                    selectedSource = source
                                    moreMenuExpanded = false
                                },
                            )
                        }
                    }
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text("复制当前日志") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        enabled = filteredLogs.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            clipboard.setText(AnnotatedString(filteredLogs.toClipboardText()))
                            Toast.makeText(context, "当前日志已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("分享当前日志") },
                        leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                        enabled = filteredLogs.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            onShare(filteredLogs.toClipboardText())
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("导出当前日志") },
                        leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
                        enabled = filteredLogs.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            onExportFile(filteredLogs.toClipboardText())
                        },
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text("清空日志", color = if (logs.isNotEmpty()) palette.danger else palette.mutedText) },
                        leadingIcon = {
                            Icon(
                                Icons.Rounded.DeleteSweep,
                                contentDescription = null,
                                tint = if (logs.isNotEmpty()) palette.danger else palette.mutedText,
                            )
                        },
                        enabled = logs.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            confirmClear = true
                        },
                    )
                }
            }
        }

        PulseCollapsibleSearchBar(
            visible = searchOpen,
            query = query,
            onQueryChange = { query = it },
            placeholder = "搜索日志时间、级别或内容",
        )

        if (levels.size > 1) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                levels.forEach { level ->
                    val count = if (level == "全部") queryMatched.size else queryMatched.count { it.level == level }
                    PulseFilterPill(
                        label = "$level ($count)",
                        selected = selectedLevel == level,
                        onClick = { selectedLevel = level },
                    )
                }
            }
        }

        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (message.isNotBlank()) {
                item {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = palette.tonalBlock,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = message,
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.mutedText,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        )
                    }
                }
            }
            if (filteredLogs.isEmpty()) {
                item {
                    PulseEmptyStateCard(
                        title = if (logs.isEmpty()) "暂无日志记录" else "没有匹配的日志",
                    )
                }
            }
            itemsIndexed(filteredLogs, key = { index, item -> "${item.time}-${item.level}-$index" }) { _, item ->
                var itemMenuExpanded by remember(item.time, item.level, item.message) { mutableStateOf(false) }
                val (levelBg, levelFg) = when {
                    item.level.isLogError() -> palette.dangerContainer to palette.danger
                    item.level.isLogWarning() -> palette.warningContainer to palette.warning
                    else -> MaterialTheme.colorScheme.primary.copy(alpha = 0.12f) to MaterialTheme.colorScheme.primary
                }

                Box {
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = adaptiveCardColor(),
                        border = BorderStroke(1.dp, palette.cardBorder),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(18.dp))
                            .combinedClickable(
                                onClick = {},
                                onLongClick = { itemMenuExpanded = true },
                            ),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 11.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                PulseBadgePill(
                                    text = item.level.ifBlank { "INFO" }.uppercase(),
                                    containerColor = levelBg,
                                    contentColor = levelFg,
                                )
                                PulseBadgePill(text = item.source.ifBlank { "Pulse" })
                                Box(modifier = Modifier.weight(1f))
                                Text(
                                    text = item.time,
                                    style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                                    color = palette.mutedText,
                                )
                            }
                            Text(
                                text = item.message,
                                style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                        }
                    }

                    DropdownMenu(
                        expanded = itemMenuExpanded,
                        onDismissRequest = { itemMenuExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("复制完整日志") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                itemMenuExpanded = false
                                clipboard.setText(AnnotatedString(item.toLogLine()))
                                Toast.makeText(context, "日志已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("复制消息内容") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                itemMenuExpanded = false
                                clipboard.setText(AnnotatedString(item.message))
                                Toast.makeText(context, "日志消息已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("筛选同级别") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                itemMenuExpanded = false
                                selectedLevel = item.level
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("筛选同来源") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                itemMenuExpanded = false
                                selectedSource = item.source.ifBlank { "未知来源" }
                            },
                        )
                    }
                }
            }
        }
    }
}

private fun List<LogItem>.toClipboardText(): String = joinToString("\n") { it.toLogLine() }

private fun LogItem.toLogLine(): String = "$time\t${source.ifBlank { "未知来源" }}\t$level\t$message"

private fun String.isLogError(): Boolean {
    val value = lowercase()
    return value == "error" || value == "fatal" || value == "错误"
}

private fun String.isLogWarning(): Boolean {
    val value = lowercase()
    return value == "warning" || value == "warn" || value == "警告"
}
