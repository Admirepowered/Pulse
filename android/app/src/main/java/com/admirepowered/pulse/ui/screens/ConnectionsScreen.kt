package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteSweep
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FilterAlt
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.ConnectionItem
import com.admirepowered.pulse.ui.TrafficSnapshot
import com.admirepowered.pulse.ui.components.ConnectedSegmentedBar
import com.admirepowered.pulse.ui.components.PulseActionPill
import com.admirepowered.pulse.ui.components.PulseBadgePill
import com.admirepowered.pulse.ui.components.PulseCard
import com.admirepowered.pulse.ui.components.PulseCollapsibleSearchBar
import com.admirepowered.pulse.ui.components.PulseEmptyStateCard
import com.admirepowered.pulse.ui.components.PulseFilterPill
import com.admirepowered.pulse.ui.components.PulseRemovableChip
import com.admirepowered.pulse.ui.components.PulseSubScreenHeader
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
fun ConnectionsScreen(
    connections: List<ConnectionItem>,
    closedConnections: List<ConnectionItem>,
    traffic: TrafficSnapshot,
    loading: Boolean,
    message: String,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    onClose: (String) -> Unit,
    onCloseAll: () -> Unit,
    onClearClosed: () -> Unit,
    onShare: (String) -> Unit,
    onExportFile: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var sort by rememberSaveable { mutableStateOf(ConnectionSort.Default) }
    var expandedConnectionId by remember { mutableStateOf<String?>(null) }
    var tab by rememberSaveable { mutableStateOf(ConnectionTab.Active) }
    var networkFilter by rememberSaveable { mutableStateOf("全部网络") }
    var typeFilter by rememberSaveable { mutableStateOf("全部类型") }
    var ruleFilter by rememberSaveable { mutableStateOf("全部规则") }
    var processFilter by rememberSaveable { mutableStateOf("全部进程") }
    var autoRefresh by rememberSaveable { mutableStateOf(true) }
    var confirmCloseAll by remember { mutableStateOf(false) }
    var confirmClearClosed by remember { mutableStateOf(false) }
    var showFilterSheet by remember { mutableStateOf(false) }
    var overflowMenuExpanded by remember { mutableStateOf(false) }

    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors
    val rows = if (tab == ConnectionTab.Active) connections else closedConnections

    val networkFilters = remember(rows) {
        listOf("全部网络") + rows.map { it.network.ifBlank { "未知网络" } }.distinct().sorted()
    }
    val typeFilters = remember(rows) {
        listOf("全部类型") + rows.map { it.connectionType.ifBlank { "未知类型" } }.distinct().sorted()
    }
    val ruleFilters = remember(rows) {
        listOf("全部规则") + rows.map { it.rule.ifBlank { "未知规则" } }.distinct().sorted()
    }
    val processFilters = remember(rows) {
        listOf("全部进程") + rows.map { it.process.ifBlank { "未知进程" } }.distinct().sorted()
    }

    val queryMatchedConnections = remember(rows, query) {
        val value = query.trim().lowercase()
        rows.filter { connection ->
            value.isBlank() || listOf(
                connection.host,
                connection.destinationIp,
                connection.source,
                connection.network,
                connection.connectionType,
                connection.process,
                connection.rule,
                connection.rulePayload,
                connection.chains,
                connection.download,
                connection.upload,
            ).any { it.lowercase().contains(value) }
        }
    }
    val filteredConnections = remember(queryMatchedConnections, networkFilter, typeFilter, ruleFilter, processFilter) {
        queryMatchedConnections.filter { connection ->
            (networkFilter == "全部网络" || connection.network.ifBlank { "未知网络" } == networkFilter) &&
                (typeFilter == "全部类型" || connection.connectionType.ifBlank { "未知类型" } == typeFilter) &&
                (ruleFilter == "全部规则" || connection.rule.ifBlank { "未知规则" } == ruleFilter) &&
                (processFilter == "全部进程" || connection.process.ifBlank { "未知进程" } == processFilter)
        }
    }
    val sortedConnections = remember(filteredConnections, sort) {
        when (sort) {
            ConnectionSort.Default -> filteredConnections
            ConnectionSort.DownloadAsc -> filteredConnections.sortedBy { it.downloadBytes }
            ConnectionSort.DownloadDesc -> filteredConnections.sortedByDescending { it.downloadBytes }
            ConnectionSort.UploadAsc -> filteredConnections.sortedBy { it.uploadBytes }
            ConnectionSort.UploadDesc -> filteredConnections.sortedByDescending { it.uploadBytes }
            ConnectionSort.DownloadSpeedAsc -> filteredConnections.sortedBy { it.downloadSpeedBytes }
            ConnectionSort.DownloadSpeedDesc -> filteredConnections.sortedByDescending { it.downloadSpeedBytes }
            ConnectionSort.UploadSpeedAsc -> filteredConnections.sortedBy { it.uploadSpeedBytes }
            ConnectionSort.UploadSpeedDesc -> filteredConnections.sortedByDescending { it.uploadSpeedBytes }
        }
    }

    val hasActiveFilters = networkFilter != "全部网络" ||
        typeFilter != "全部类型" ||
        ruleFilter != "全部规则" ||
        processFilter != "全部进程" ||
        sort != ConnectionSort.Default

    fun resetFilters() {
        query = ""
        searchOpen = false
        networkFilter = "全部网络"
        typeFilter = "全部类型"
        ruleFilter = "全部规则"
        processFilter = "全部进程"
        sort = ConnectionSort.Default
        expandedConnectionId = null
    }

    LaunchedEffect(autoRefresh) {
        while (autoRefresh) {
            delay(2_000)
            onRefresh()
        }
    }
    LaunchedEffect(networkFilters, typeFilters, ruleFilters, processFilters) {
        if (networkFilter !in networkFilters) networkFilter = "全部网络"
        if (typeFilter !in typeFilters) typeFilter = "全部类型"
        if (ruleFilter !in ruleFilters) ruleFilter = "全部规则"
        if (processFilter !in processFilters) processFilter = "全部进程"
    }

    if (confirmCloseAll) {
        AlertDialog(
            onDismissRequest = { confirmCloseAll = false },
            title = { Text("全部断开") },
            text = { Text("确定断开当前 ${connections.size} 个活动连接吗？") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmCloseAll = false
                        onCloseAll()
                    },
                ) {
                    Text("断开", color = palette.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmCloseAll = false }) { Text("取消") }
            },
        )
    }
    if (confirmClearClosed) {
        AlertDialog(
            onDismissRequest = { confirmClearClosed = false },
            title = { Text("清空已断开历史") },
            text = { Text("确定清空 ${closedConnections.size} 条已断开连接历史吗？") },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmClearClosed = false
                        onClearClosed()
                        expandedConnectionId = null
                    },
                ) {
                    Text("清空", color = palette.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmClearClosed = false }) { Text("取消") }
            },
        )
    }

    if (showFilterSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showFilterSheet = false },
            sheetState = sheetState,
            containerColor = palette.cardSurface,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("筛选与排序", style = MaterialTheme.typography.titleLarge)
                    if (hasActiveFilters) {
                        TextButton(onClick = { resetFilters() }) {
                            Text("重置全部")
                        }
                    }
                }
                SheetFilterSection("排序方式") {
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        ConnectionSort.entries.forEach { item ->
                            PulseFilterPill(
                                label = item.label,
                                selected = sort == item,
                                onClick = { sort = item },
                            )
                        }
                    }
                }
                if (networkFilters.size > 1) {
                    SheetFilterSection("网络协议") {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            networkFilters.forEach { item ->
                                PulseFilterPill(
                                    label = item,
                                    selected = networkFilter == item,
                                    onClick = { networkFilter = item },
                                )
                            }
                        }
                    }
                }
                if (typeFilters.size > 1) {
                    SheetFilterSection("连接类型") {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            typeFilters.forEach { item ->
                                PulseFilterPill(
                                    label = item,
                                    selected = typeFilter == item,
                                    onClick = { typeFilter = item },
                                )
                            }
                        }
                    }
                }
                if (ruleFilters.size > 1) {
                    SheetFilterSection("匹配规则") {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            ruleFilters.forEach { item ->
                                PulseFilterPill(
                                    label = item,
                                    selected = ruleFilter == item,
                                    onClick = { ruleFilter = item },
                                )
                            }
                        }
                    }
                }
                if (processFilters.size > 1) {
                    SheetFilterSection("来源进程") {
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            processFilters.forEach { item ->
                                PulseFilterPill(
                                    label = item,
                                    selected = processFilter == item,
                                    onClick = { processFilter = item },
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        PulseSubScreenHeader(
            title = "连接",
            badge = "${sortedConnections.size}/${rows.size}",
            onBack = onBack,
        ) {
            if (loading) {
                CircularProgressIndicator(
                    modifier = Modifier
                        .padding(end = 4.dp)
                        .size(16.dp),
                    strokeWidth = 2.dp,
                )
            }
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
                        contentDescription = if (autoRefresh) "暂停刷新" else "自动刷新",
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
                    contentDescription = "搜索连接",
                )
            }
            IconButton(onClick = { showFilterSheet = true }) {
                Icon(
                    imageVector = Icons.Rounded.Tune,
                    contentDescription = "筛选与排序",
                    tint = if (hasActiveFilters) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                )
            }
            Box {
                IconButton(onClick = { overflowMenuExpanded = true }) {
                    Icon(Icons.Rounded.MoreVert, contentDescription = "更多操作")
                }
                DropdownMenu(
                    expanded = overflowMenuExpanded,
                    onDismissRequest = { overflowMenuExpanded = false },
                ) {
                    DropdownMenuItem(
                        text = { Text("立即刷新") },
                        leadingIcon = { Icon(Icons.Rounded.Refresh, contentDescription = null) },
                        enabled = !loading,
                        onClick = {
                            overflowMenuExpanded = false
                            onRefresh()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("复制当前连接") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        enabled = sortedConnections.isNotEmpty(),
                        onClick = {
                            overflowMenuExpanded = false
                            clipboard.setText(AnnotatedString(sortedConnections.toClipboardText(tab)))
                            Toast.makeText(context, "当前连接已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("分享当前连接") },
                        leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                        enabled = sortedConnections.isNotEmpty(),
                        onClick = {
                            overflowMenuExpanded = false
                            onShare(sortedConnections.toClipboardText(tab))
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("导出当前连接") },
                        leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
                        enabled = sortedConnections.isNotEmpty(),
                        onClick = {
                            overflowMenuExpanded = false
                            onExportFile(sortedConnections.toClipboardText(tab))
                        },
                    )
                    HorizontalDivider()
                    val canClear = if (tab == ConnectionTab.Active) connections.isNotEmpty() else closedConnections.isNotEmpty()
                    DropdownMenuItem(
                        text = {
                            Text(
                                if (tab == ConnectionTab.Active) "全部断开" else "清空已断开历史",
                                color = if (canClear) palette.danger else palette.mutedText,
                            )
                        },
                        leadingIcon = {
                            Icon(
                                Icons.Rounded.DeleteSweep,
                                contentDescription = null,
                                tint = if (canClear) palette.danger else palette.mutedText,
                            )
                        },
                        enabled = canClear,
                        onClick = {
                            overflowMenuExpanded = false
                            if (tab == ConnectionTab.Active) confirmCloseAll = true else confirmClearClosed = true
                        },
                    )
                }
            }
        }

        PulseCollapsibleSearchBar(
            visible = searchOpen,
            query = query,
            onQueryChange = { query = it },
            placeholder = "搜索域名、IP、规则或进程",
        )

        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            // Compact Traffic & Memory Summary Card
            item {
                PulseCard(shape = RoundedCornerShape(22.dp)) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        MiniStatTile(
                            label = "下载",
                            primary = traffic.downloadSpeed,
                            secondary = traffic.downloadTotal,
                            accent = palette.downloadAccent,
                            modifier = Modifier.weight(1f),
                        )
                        MiniStatTile(
                            label = "上传",
                            primary = traffic.uploadSpeed,
                            secondary = traffic.uploadTotal,
                            accent = palette.uploadAccent,
                            modifier = Modifier.weight(1f),
                        )
                        MiniStatTile(
                            label = "内存",
                            primary = traffic.memory,
                            secondary = "${connections.size} 活跃",
                            accent = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.weight(0.85f),
                        )
                    }
                }
            }

            // Active / Closed Tab Switcher + Quick Danger Action
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    ConnectedSegmentedBar(
                        items = ConnectionTab.entries,
                        selected = tab,
                        onSelect = { next ->
                            tab = next
                            expandedConnectionId = null
                            networkFilter = "全部网络"
                            typeFilter = "全部类型"
                            ruleFilter = "全部规则"
                            processFilter = "全部进程"
                        },
                        labelOf = { item ->
                            val count = if (item == ConnectionTab.Active) connections.size else closedConnections.size
                            "${item.label} ($count)"
                        },
                        modifier = Modifier.weight(1f),
                    )
                    val canAction = if (tab == ConnectionTab.Active) connections.isNotEmpty() else closedConnections.isNotEmpty()
                    PulseActionPill(
                        label = if (tab == ConnectionTab.Active) "断开全部" else "清空",
                        icon = Icons.Rounded.DeleteSweep,
                        enabled = canAction,
                        containerColor = palette.dangerContainer,
                        contentColor = palette.danger,
                        onClick = {
                            if (tab == ConnectionTab.Active) confirmCloseAll = true else confirmClearClosed = true
                        },
                    )
                }
            }

            // Active filters strip
            if (hasActiveFilters) {
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (sort != ConnectionSort.Default) {
                            PulseRemovableChip("排序: ${sort.label}") { sort = ConnectionSort.Default }
                        }
                        if (networkFilter != "全部网络") {
                            PulseRemovableChip("网络: $networkFilter") { networkFilter = "全部网络" }
                        }
                        if (typeFilter != "全部类型") {
                            PulseRemovableChip("类型: $typeFilter") { typeFilter = "全部类型" }
                        }
                        if (ruleFilter != "全部规则") {
                            PulseRemovableChip("规则: $ruleFilter") { ruleFilter = "全部规则" }
                        }
                        if (processFilter != "全部进程") {
                            PulseRemovableChip("进程: $processFilter") { processFilter = "全部进程" }
                        }
                    }
                }
            }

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

            if (!loading && sortedConnections.isEmpty()) {
                item {
                    PulseEmptyStateCard(
                        title = if (query.isBlank() && !hasActiveFilters) {
                            if (tab == ConnectionTab.Active) "暂无活动连接" else "暂无已断开连接"
                        } else {
                            "没有匹配的连接"
                        },
                        subtitle = if (hasActiveFilters || query.isNotBlank()) "可点击右上角筛选图标重置条件" else null,
                    )
                }
            }

            items(sortedConnections, key = { "${it.id}-${it.closedAt}" }) { connection ->
                val expanded = expandedConnectionId == connection.id
                var rowMenuExpanded by remember(connection.id, connection.closedAt) { mutableStateOf(false) }

                Box {
                    Surface(
                        shape = RoundedCornerShape(20.dp),
                        color = adaptiveCardColor(),
                        border = BorderStroke(
                            1.dp,
                            if (expanded) MaterialTheme.colorScheme.primary.copy(alpha = 0.45f) else palette.cardBorder,
                        ),
                        shadowElevation = if (PulseThemeTokens.hasCustomBackground) 0.dp else 1.dp,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(20.dp))
                            .combinedClickable(
                                onClick = { expandedConnectionId = if (expanded) null else connection.id },
                                onLongClick = { rowMenuExpanded = true },
                            ),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 13.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = connection.host.ifBlank { connection.destinationIp.ifBlank { "未知目标" } },
                                    style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                if (tab == ConnectionTab.Active) {
                                    Surface(
                                        shape = CircleShape,
                                        color = palette.tonalBlock,
                                        modifier = Modifier
                                            .size(28.dp)
                                            .clip(CircleShape)
                                            .clickable { onClose(connection.id) },
                                    ) {
                                        Box(contentAlignment = Alignment.Center) {
                                            Icon(
                                                imageVector = Icons.Rounded.Close,
                                                contentDescription = "断开连接",
                                                tint = palette.mutedText,
                                                modifier = Modifier.size(15.dp),
                                            )
                                        }
                                    }
                                }
                                Icon(
                                    imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                    contentDescription = null,
                                    tint = palette.mutedText,
                                    modifier = Modifier.size(20.dp),
                                )
                            }

                            // Badges + Speed row
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                if (connection.network.isNotBlank()) {
                                    PulseBadgePill(
                                        text = connection.network.uppercase(),
                                        containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                                        contentColor = MaterialTheme.colorScheme.primary,
                                    )
                                }
                                if (connection.rule.isNotBlank()) {
                                    PulseBadgePill(text = connection.rule)
                                }
                                if (connection.chains.isNotBlank()) {
                                    PulseBadgePill(
                                        text = connection.chains,
                                        modifier = Modifier.weight(1f, fill = false),
                                    )
                                }
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "累计 ↓ ${connection.download} · ↑ ${connection.upload}",
                                    style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                                    color = palette.mutedText,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    SpeedTinyBadge(
                                        icon = Icons.Rounded.ArrowDownward,
                                        text = connection.downloadSpeed,
                                        color = palette.downloadAccent,
                                    )
                                    SpeedTinyBadge(
                                        icon = Icons.Rounded.ArrowUpward,
                                        text = connection.uploadSpeed,
                                        color = palette.uploadAccent,
                                    )
                                }
                            }

                            AnimatedVisibility(visible = expanded) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(14.dp))
                                        .background(palette.tonalBlock)
                                        .padding(12.dp),
                                    verticalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    connection.detailPairs().forEach { (k, v) ->
                                        Row(
                                            modifier = Modifier.fillMaxWidth(),
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                        ) {
                                            Text(
                                                text = k,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = palette.mutedText,
                                                modifier = Modifier.weight(0.28f),
                                            )
                                            Text(
                                                text = v,
                                                style = MaterialTheme.typography.bodySmall.copy(fontFeatureSettings = "tnum"),
                                                modifier = Modifier.weight(0.72f),
                                            )
                                        }
                                    }
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(top = 6.dp),
                                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        PulseActionPill(
                                            label = "复制详情",
                                            icon = Icons.Rounded.ContentCopy,
                                            containerColor = adaptiveCardColor(),
                                            onClick = {
                                                clipboard.setText(AnnotatedString(connection.toClipboardText()))
                                                Toast.makeText(context, "连接信息已复制", Toast.LENGTH_SHORT).show()
                                            },
                                            modifier = Modifier.weight(1f),
                                        )
                                        if (connection.rule.isNotBlank()) {
                                            PulseActionPill(
                                                label = "同规则",
                                                icon = Icons.Rounded.FilterAlt,
                                                containerColor = adaptiveCardColor(),
                                                onClick = { ruleFilter = connection.rule },
                                                modifier = Modifier.weight(1f),
                                            )
                                        }
                                        if (tab == ConnectionTab.Active) {
                                            PulseActionPill(
                                                label = "断开",
                                                icon = Icons.Rounded.Close,
                                                containerColor = palette.dangerContainer,
                                                contentColor = palette.danger,
                                                onClick = { onClose(connection.id) },
                                                modifier = Modifier.weight(0.9f),
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }

                    DropdownMenu(
                        expanded = rowMenuExpanded,
                        onDismissRequest = { rowMenuExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("复制连接详情") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                rowMenuExpanded = false
                                clipboard.setText(AnnotatedString(connection.toClipboardText()))
                                Toast.makeText(context, "连接信息已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        if (tab == ConnectionTab.Active) {
                            DropdownMenuItem(
                                text = { Text("断开连接", color = palette.danger) },
                                leadingIcon = { Icon(Icons.Rounded.Close, contentDescription = null, tint = palette.danger) },
                                onClick = {
                                    rowMenuExpanded = false
                                    onClose(connection.id)
                                },
                            )
                        }
                        DropdownMenuItem(
                            text = { Text("筛选同网络") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                rowMenuExpanded = false
                                networkFilter = connection.network.ifBlank { "未知网络" }
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("筛选同类型") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                rowMenuExpanded = false
                                typeFilter = connection.connectionType.ifBlank { "未知类型" }
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("筛选同规则") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                rowMenuExpanded = false
                                ruleFilter = connection.rule.ifBlank { "未知规则" }
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("筛选同进程") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                rowMenuExpanded = false
                                processFilter = connection.process.ifBlank { "未知进程" }
                            },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun MiniStatTile(
    label: String,
    primary: String,
    secondary: String,
    accent: Color,
    modifier: Modifier = Modifier,
) {
    val palette = PulseThemeTokens.colors
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(palette.tonalBlock)
            .padding(horizontal = 10.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = accent,
            maxLines = 1,
        )
        Text(
            text = primary,
            style = MaterialTheme.typography.titleSmall.copy(
                fontWeight = FontWeight.Bold,
                fontFeatureSettings = "tnum",
            ),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = secondary,
            style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
            color = palette.mutedText,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun SpeedTinyBadge(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    text: String,
    color: Color,
) {
    Row(
        horizontalArrangement = Arrangement.spacedBy(2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(12.dp))
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
            color = color,
            maxLines = 1,
        )
    }
}

@Composable
private fun SheetFilterSection(
    title: String,
    content: @Composable () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = PulseThemeTokens.colors.mutedText,
        )
        content()
    }
}

private fun ConnectionItem.detailPairs(): List<Pair<String, String>> {
    return listOfNotNull(
        ("ID" to id).takeIf { id.isNotBlank() },
        ("目标" to destinationIp.ifBlank { host }).takeIf { host.isNotBlank() || destinationIp.isNotBlank() },
        ("来源" to source).takeIf { source.isNotBlank() },
        ("进程" to process).takeIf { process.isNotBlank() },
        ("网络" to network).takeIf { network.isNotBlank() },
        ("类型" to connectionType).takeIf { connectionType.isNotBlank() },
        ("规则" to rule).takeIf { rule.isNotBlank() },
        ("规则内容" to rulePayload).takeIf { rulePayload.isNotBlank() },
        ("代理链路" to chains).takeIf { chains.isNotBlank() },
        ("开始时间" to start).takeIf { start.isNotBlank() },
        ("断开时间" to closedAt.toClosedTimeLabel()).takeIf { closedAt > 0 },
        "下载" to "$download ($downloadSpeed)",
        "上传" to "$upload ($uploadSpeed)",
    )
}

private fun ConnectionItem.toClipboardText(): String {
    return detailPairs().joinToString("\n") { (k, v) -> "$k: $v" }
}

private fun List<ConnectionItem>.toClipboardText(tab: ConnectionTab): String {
    val title = if (tab == ConnectionTab.Active) "活动连接" else "已断开连接"
    return joinToString("\n\n") { connection ->
        "$title\n${connection.toClipboardText()}"
    }
}

private fun Long.toClosedTimeLabel(): String {
    if (this <= 0) return ""
    return closedTimeFormat.format(Date(this * 1000))
}

private val closedTimeFormat = SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault())

private enum class ConnectionTab(val label: String) {
    Active("活动"),
    Closed("已断开"),
}

private enum class ConnectionSort(val label: String) {
    Default("默认"),
    DownloadDesc("下载总量↓"),
    DownloadAsc("下载总量↑"),
    UploadDesc("上传总量↓"),
    UploadAsc("上传总量↑"),
    DownloadSpeedDesc("下载速度↓"),
    DownloadSpeedAsc("下载速度↑"),
    UploadSpeedDesc("上传速度↓"),
    UploadSpeedAsc("上传速度↑"),
}
