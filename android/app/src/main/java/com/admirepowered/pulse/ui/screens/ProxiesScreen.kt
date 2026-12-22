package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.GridView
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.MyLocation
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material.icons.rounded.ViewAgenda
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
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
import com.admirepowered.pulse.ui.ProxyGroupItem
import com.admirepowered.pulse.ui.ProxyItem
import com.admirepowered.pulse.ui.components.PulseCard
import com.admirepowered.pulse.ui.components.SelectionBadge
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.components.delayContainerColor
import com.admirepowered.pulse.ui.components.delayTextColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens
import java.text.Collator
import java.util.Locale
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProxiesScreen(
    groups: List<ProxyGroupItem>,
    loading: Boolean,
    measuring: Boolean,
    measuringProxyId: String?,
    measuringGroupName: String?,
    message: String,
    onProxySelect: (String) -> Unit,
    onTestProxyDelays: () -> Unit,
    onTestProxyGroupDelays: (String) -> Unit,
    onTestProxyDelay: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var filter by rememberSaveable { mutableStateOf(ProxyFilter.All) }
    var sortMode by rememberSaveable { mutableStateOf(ProxySortMode.Default) }
    var tabViewMode by rememberSaveable { mutableStateOf(true) }
    var selectedGroupName by rememberSaveable { mutableStateOf("") }
    var expandedListGroups by remember { mutableStateOf<Set<String>>(emptySet()) }
    var showGroupPickerSheet by remember { mutableStateOf(false) }
    var optionsMenuExpanded by remember { mutableStateOf(false) }

    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val palette = PulseThemeTokens.colors

    val filteredGroups = remember(groups, query, filter, sortMode) {
        val keyword = query.trim().lowercase()
        groups.mapNotNull { group ->
            val groupMatches = keyword.isBlank() ||
                listOf(group.name, group.type, group.selectedName).any { it.lowercase().contains(keyword) }
            val matchedProxies = (if (groupMatches) {
                group.proxies
            } else {
                group.proxies.filter { proxy ->
                    listOf(proxy.name, proxy.group).any { it.lowercase().contains(keyword) }
                }
            }).filter(filter::matches).sortedWith(sortMode.comparator())
            if (matchedProxies.isEmpty()) null else group.copy(proxies = matchedProxies)
        }
    }

    val activeGroup = remember(filteredGroups, selectedGroupName) {
        filteredGroups.firstOrNull { it.name == selectedGroupName } ?: filteredGroups.firstOrNull()
    }

    LaunchedEffect(filteredGroups, activeGroup?.name) {
        if (activeGroup != null && selectedGroupName != activeGroup.name) {
            selectedGroupName = activeGroup.name
        }
    }

    val tabRowState = rememberLazyListState()
    val gridState = rememberLazyGridState()
    val activeGroupIndex = remember(filteredGroups, activeGroup?.name) {
        filteredGroups.indexOfFirst { it.name == activeGroup?.name }.coerceAtLeast(0)
    }

    LaunchedEffect(activeGroupIndex, filteredGroups.size) {
        if (filteredGroups.isNotEmpty() && activeGroupIndex in filteredGroups.indices) {
            tabRowState.animateScrollToItem(activeGroupIndex)
        }
    }

    val visibleProxies = remember(filteredGroups) { filteredGroups.flatMap { it.proxies } }
    val hasActiveFilterOrSort = query.isNotBlank() || filter != ProxyFilter.All || sortMode != ProxySortMode.Default

    if (showGroupPickerSheet && filteredGroups.isNotEmpty()) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showGroupPickerSheet = false },
            sheetState = sheetState,
            containerColor = palette.cardSurface,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = "选择代理组 (${filteredGroups.size})",
                    style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 4.dp),
                )
                LazyColumn(
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    items(filteredGroups, key = { it.name }) { group ->
                        val isCurrent = group.name == activeGroup?.name
                        Surface(
                            shape = RoundedCornerShape(16.dp),
                            color = if (isCurrent) {
                                MaterialTheme.colorScheme.primary.copy(alpha = 0.12f)
                            } else {
                                palette.tonalBlock
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(16.dp))
                                .clickable {
                                    selectedGroupName = group.name
                                    showGroupPickerSheet = false
                                },
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(2.dp),
                                ) {
                                    Text(
                                        text = group.name,
                                        style = MaterialTheme.typography.titleMedium,
                                        color = if (isCurrent) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                                    )
                                    Text(
                                        text = "${group.normalizedType()} · ${group.selectedName.ifBlank { "未选择" }}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = palette.mutedText,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                Text(
                                    text = "${group.proxies.size}",
                                    style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                    color = palette.mutedText,
                                )
                                if (isCurrent) {
                                    SelectionBadge(size = 20.dp)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Top bar
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(start = 20.dp, end = 12.dp, top = 12.dp, bottom = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Row(
                    modifier = Modifier.weight(1f),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "节点",
                        style = MaterialTheme.typography.headlineMedium,
                    )
                    if (groups.isNotEmpty()) {
                        Surface(
                            shape = CircleShape,
                            color = palette.tonalBlock,
                        ) {
                            Text(
                                text = "${groups.size}",
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                color = palette.mutedText,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
                            )
                        }
                    }
                }
                if (loading) {
                    CircularProgressIndicator(
                        modifier = Modifier
                            .padding(end = 6.dp)
                            .size(18.dp),
                        strokeWidth = 2.dp,
                    )
                }
                IconButton(
                    onClick = {
                        if (searchOpen && query.isNotBlank()) {
                            query = ""
                        } else {
                            searchOpen = !searchOpen
                        }
                    },
                ) {
                    Icon(
                        imageVector = if (searchOpen) Icons.Rounded.Close else Icons.Rounded.Search,
                        contentDescription = "搜索节点",
                    )
                }
                if (tabViewMode && activeGroup != null) {
                    IconButton(
                        onClick = {
                            val selectedIdx = activeGroup.proxies.indexOfFirst { it.selected }
                            if (selectedIdx >= 0) {
                                scope.launch { gridState.animateScrollToItem(selectedIdx) }
                            }
                        },
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.MyLocation,
                            contentDescription = "定位当前节点",
                        )
                    }
                }
                IconButton(onClick = { tabViewMode = !tabViewMode }) {
                    Icon(
                        imageVector = if (tabViewMode) Icons.Rounded.ViewAgenda else Icons.Rounded.GridView,
                        contentDescription = if (tabViewMode) "切换列表视图" else "切换标签视图",
                    )
                }
                Box {
                    IconButton(onClick = { optionsMenuExpanded = true }) {
                        Icon(
                            imageVector = Icons.Rounded.Tune,
                            contentDescription = "排序与筛选",
                            tint = if (hasActiveFilterOrSort) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    DropdownMenu(
                        expanded = optionsMenuExpanded,
                        onDismissRequest = { optionsMenuExpanded = false },
                    ) {
                        ProxySortMode.entries.forEach { mode ->
                            DropdownMenuItem(
                                text = { Text("排序: ${mode.label}") },
                                trailingIcon = {
                                    if (sortMode == mode) {
                                        Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                                    }
                                },
                                onClick = {
                                    sortMode = mode
                                    optionsMenuExpanded = false
                                },
                            )
                        }
                        HorizontalDivider()
                        ProxyFilter.entries.forEach { item ->
                            DropdownMenuItem(
                                text = { Text("筛选: ${item.label}") },
                                trailingIcon = {
                                    if (filter == item) {
                                        Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                                    }
                                },
                                onClick = {
                                    filter = item
                                    optionsMenuExpanded = false
                                },
                            )
                        }
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text("测速全部代理组") },
                            leadingIcon = { Icon(Icons.Rounded.Speed, contentDescription = null, modifier = Modifier.size(18.dp)) },
                            enabled = groups.isNotEmpty() && !measuring && measuringGroupName == null,
                            onClick = {
                                optionsMenuExpanded = false
                                onTestProxyDelays()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("复制可见节点") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp)) },
                            enabled = visibleProxies.isNotEmpty(),
                            onClick = {
                                optionsMenuExpanded = false
                                clipboard.setText(AnnotatedString(formatVisibleProxiesText(filteredGroups)))
                                Toast.makeText(context, "已复制 ${visibleProxies.size} 个节点", Toast.LENGTH_SHORT).show()
                            },
                        )
                        if (hasActiveFilterOrSort) {
                            DropdownMenuItem(
                                text = { Text("重置筛选与排序") },
                                leadingIcon = { Icon(Icons.Rounded.Close, contentDescription = null, modifier = Modifier.size(18.dp)) },
                                onClick = {
                                    query = ""
                                    searchOpen = false
                                    filter = ProxyFilter.All
                                    sortMode = ProxySortMode.Default
                                    optionsMenuExpanded = false
                                },
                            )
                        }
                    }
                }
            }

            // Collapsible Search Bar
            AnimatedVisibility(visible = searchOpen || query.isNotBlank()) {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        unfocusedContainerColor = adaptiveCardColor(),
                        focusedContainerColor = adaptiveCardColor(),
                        unfocusedBorderColor = palette.cardBorder,
                    ),
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, modifier = Modifier.size(20.dp)) },
                    trailingIcon = {
                        if (query.isNotBlank()) {
                            IconButton(onClick = { query = "" }) {
                                Icon(Icons.Rounded.Close, contentDescription = "清空搜索", modifier = Modifier.size(18.dp))
                            }
                        }
                    },
                    placeholder = { Text("搜索代理组或节点名称") },
                )
            }

            // Active status / message banner
            if (message.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = palette.tonalBlock,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                ) {
                    Text(
                        text = message,
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.mutedText,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    )
                }
            }

            // Active filter badge strip (only when filters/sorts are active)
            if (hasActiveFilterOrSort) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (filter != ProxyFilter.All) {
                        ActiveFilterBadge(label = filter.label) { filter = ProxyFilter.All }
                    }
                    if (sortMode != ProxySortMode.Default) {
                        ActiveFilterBadge(label = sortMode.label) { sortMode = ProxySortMode.Default }
                    }
                }
            }

            if (filteredGroups.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = when {
                                loading -> "正在加载节点..."
                                groups.isEmpty() -> "暂无代理节点"
                                else -> "没有匹配的节点"
                            },
                            style = MaterialTheme.typography.titleMedium,
                            color = palette.mutedText,
                        )
                        if (groups.isEmpty() && !loading) {
                            Text(
                                text = "请先在订阅页导入配置并启动代理",
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.mutedText.copy(alpha = 0.8f),
                            )
                        }
                    }
                }
            } else if (tabViewMode) {
                // FlClash GroupTabs pill strip
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp, bottom = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    LazyRow(
                        state = tabRowState,
                        modifier = Modifier.weight(1f),
                        contentPadding = PaddingValues(start = 16.dp, end = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        items(filteredGroups, key = { it.name }) { group ->
                            val selected = group.name == activeGroup?.name
                            val tabBg by animateColorAsState(
                                targetValue = if (selected) MaterialTheme.colorScheme.primary else adaptiveCardColor(),
                                animationSpec = tween(160),
                                label = "groupTabBg",
                            )
                            val tabFg by animateColorAsState(
                                targetValue = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                                animationSpec = tween(160),
                                label = "groupTabFg",
                            )
                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = tabBg,
                                border = if (selected) null else BorderStroke(1.dp, palette.cardBorder),
                                modifier = Modifier
                                    .clip(RoundedCornerShape(14.dp))
                                    .clickable { selectedGroupName = group.name },
                            ) {
                                Text(
                                    text = group.name,
                                    style = MaterialTheme.typography.labelLarge.copy(
                                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                                    ),
                                    color = tabFg,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 9.dp),
                                )
                            }
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = adaptiveCardColor(),
                        border = BorderStroke(1.dp, palette.cardBorder),
                        modifier = Modifier
                            .padding(end = 16.dp)
                            .size(36.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .clickable { showGroupPickerSheet = true },
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            Icon(
                                imageVector = Icons.Rounded.KeyboardArrowDown,
                                contentDescription = "全部代理组",
                                modifier = Modifier.size(20.dp),
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }

                // Active group summary strip
                activeGroup?.let { group ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 18.dp, vertical = 2.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                        ) {
                            Text(
                                text = group.normalizedType(),
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                            )
                        }
                        Text(
                            text = group.selectedName.ifBlank { "未选择" },
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.mutedText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f),
                        )
                        Text(
                            text = "${group.proxies.size} 节点",
                            style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                            color = palette.mutedText,
                        )
                    }

                    Spacer(modifier = Modifier.height(6.dp))

                    // 2-column / 3-column FlClash ProxyCard Grid
                    BoxWithConstraints(modifier = Modifier.weight(1f)) {
                        val columns = when {
                            maxWidth >= 720.dp -> 3
                            else -> 2
                        }
                        LazyVerticalGrid(
                            state = gridState,
                            columns = GridCells.Fixed(columns),
                            modifier = Modifier.fillMaxSize(),
                            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 164.dp),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            items(group.proxies, key = { it.id }) { proxy ->
                                FlProxyCard(
                                    proxy = proxy,
                                    groupType = group.normalizedType(),
                                    measuringThisProxy = measuringProxyId == proxy.id,
                                    measuringAny = measuring || measuringGroupName != null || measuringProxyId != null,
                                    onSelect = { onProxySelect(proxy.id) },
                                    onTestDelay = { onTestProxyDelay(proxy.id) },
                                    onCopyName = {
                                        clipboard.setText(AnnotatedString(proxy.name))
                                        Toast.makeText(context, "已复制 ${proxy.name}", Toast.LENGTH_SHORT).show()
                                    },
                                )
                            }
                        }
                    }
                }
            } else {
                // Collapsible List view with FlClash cards inside
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 164.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    items(filteredGroups, key = { it.name }) { group ->
                        val isExpanded = group.name in expandedListGroups || query.isNotBlank()
                        val isGroupMeasuring = measuringGroupName == group.name
                        PulseCard(shape = RoundedCornerShape(22.dp)) {
                            Column(modifier = Modifier.fillMaxWidth()) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable {
                                            expandedListGroups = if (group.name in expandedListGroups) {
                                                expandedListGroups - group.name
                                            } else {
                                                expandedListGroups + group.name
                                            }
                                        }
                                        .padding(horizontal = 16.dp, vertical = 14.dp),
                                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(
                                        modifier = Modifier.weight(1f),
                                        verticalArrangement = Arrangement.spacedBy(3.dp),
                                    ) {
                                        Text(
                                            text = group.name,
                                            style = MaterialTheme.typography.titleMedium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "${group.normalizedType()} · ${group.selectedName.ifBlank { "未选择" }} · ${group.proxies.size}",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = palette.mutedText,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                    IconButton(
                                        onClick = { onTestProxyGroupDelays(group.name) },
                                        enabled = !measuring && measuringGroupName == null && measuringProxyId == null,
                                        modifier = Modifier.size(34.dp),
                                    ) {
                                        if (isGroupMeasuring) {
                                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                        } else {
                                            Icon(Icons.Rounded.Bolt, contentDescription = "测速", modifier = Modifier.size(19.dp))
                                        }
                                    }
                                    Icon(
                                        imageVector = if (isExpanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                                        contentDescription = null,
                                        tint = palette.mutedText,
                                    )
                                }
                                if (isExpanded) {
                                    Column(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(start = 12.dp, end = 12.dp, bottom = 12.dp),
                                        verticalArrangement = Arrangement.spacedBy(8.dp),
                                    ) {
                                        group.proxies.chunked(2).forEach { rowItems ->
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            ) {
                                                rowItems.forEach { proxy ->
                                                    FlProxyCard(
                                                        proxy = proxy,
                                                        groupType = group.normalizedType(),
                                                        measuringThisProxy = measuringProxyId == proxy.id,
                                                        measuringAny = measuring || measuringGroupName != null || measuringProxyId != null,
                                                        onSelect = { onProxySelect(proxy.id) },
                                                        onTestDelay = { onTestProxyDelay(proxy.id) },
                                                        onCopyName = {
                                                            clipboard.setText(AnnotatedString(proxy.name))
                                                            Toast.makeText(context, "已复制 ${proxy.name}", Toast.LENGTH_SHORT).show()
                                                        },
                                                        modifier = Modifier.weight(1f),
                                                    )
                                                }
                                                if (rowItems.size == 1) {
                                                    Spacer(modifier = Modifier.weight(1f))
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // FlClash floating delay test FAB
        if (filteredGroups.isNotEmpty()) {
            val isTestingActive = measuring ||
                (tabViewMode && activeGroup != null && measuringGroupName == activeGroup.name) ||
                (!tabViewMode && measuringGroupName != null)
            FloatingActionButton(
                onClick = {
                    if (!isTestingActive && measuringProxyId == null) {
                        if (tabViewMode && activeGroup != null) {
                            onTestProxyGroupDelays(activeGroup.name)
                        } else {
                            onTestProxyDelays()
                        }
                    }
                },
                shape = RoundedCornerShape(18.dp),
                containerColor = MaterialTheme.colorScheme.primary,
                contentColor = MaterialTheme.colorScheme.onPrimary,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(end = 18.dp, bottom = 92.dp),
            ) {
                if (isTestingActive) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(22.dp),
                        strokeWidth = 2.4.dp,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                } else {
                    Icon(
                        imageVector = Icons.Rounded.Bolt,
                        contentDescription = if (tabViewMode) "测速当前代理组" else "测速全部节点",
                        modifier = Modifier.size(24.dp),
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun FlProxyCard(
    proxy: ProxyItem,
    groupType: String,
    measuringThisProxy: Boolean,
    measuringAny: Boolean,
    onSelect: () -> Unit,
    onTestDelay: () -> Unit,
    onCopyName: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = PulseThemeTokens.colors
    var menuExpanded by remember(proxy.id) { mutableStateOf(false) }

    val cardBg = if (proxy.selected) {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.11f)
    } else {
        adaptiveCardColor()
    }
    val borderColor = if (proxy.selected) {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.65f)
    } else {
        palette.cardBorder
    }

    Box(modifier = modifier) {
        Surface(
            shape = RoundedCornerShape(18.dp),
            color = cardBg,
            border = BorderStroke(if (proxy.selected) 1.5.dp else 1.dp, borderColor),
            shadowElevation = if (PulseThemeTokens.hasCustomBackground || proxy.selected) 0.dp else 1.dp,
            modifier = Modifier
                .fillMaxWidth()
                .height(86.dp)
                .clip(RoundedCornerShape(18.dp))
                .combinedClickable(
                    onClick = onSelect,
                    onLongClick = { menuExpanded = true },
                ),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 13.dp, vertical = 11.dp),
                verticalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Text(
                        text = proxy.name,
                        style = MaterialTheme.typography.titleSmall.copy(
                            fontWeight = if (proxy.selected) FontWeight.SemiBold else FontWeight.Medium,
                        ),
                        color = if (proxy.selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    if (proxy.selected) {
                        SelectionBadge(size = 18.dp)
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (proxy.selected) "已选中" else groupType,
                        style = MaterialTheme.typography.labelSmall,
                        color = if (proxy.selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.85f) else palette.mutedText,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    DelayBadgePill(
                        delayMs = proxy.delayMs,
                        loading = measuringThisProxy,
                        enabled = !measuringAny,
                        onClick = onTestDelay,
                    )
                }
            }
        }

        DropdownMenu(
            expanded = menuExpanded,
            onDismissRequest = { menuExpanded = false },
        ) {
            DropdownMenuItem(
                text = { Text("选择此节点") },
                leadingIcon = { Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp)) },
                onClick = {
                    menuExpanded = false
                    onSelect()
                },
            )
            DropdownMenuItem(
                text = { Text("测速此节点") },
                leadingIcon = { Icon(Icons.Rounded.Bolt, contentDescription = null, modifier = Modifier.size(18.dp)) },
                enabled = !measuringAny,
                onClick = {
                    menuExpanded = false
                    onTestDelay()
                },
            )
            DropdownMenuItem(
                text = { Text("复制节点名称") },
                leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp)) },
                onClick = {
                    menuExpanded = false
                    onCopyName()
                },
            )
        }
    }
}

@Composable
private fun DelayBadgePill(
    delayMs: Int?,
    loading: Boolean,
    enabled: Boolean,
    onClick: () -> Unit,
) {
    val bg = delayContainerColor(delayMs)
    val fg = delayTextColor(delayMs)
    val label = when {
        delayMs == null -> "测速"
        delayMs <= 0 -> "超时"
        else -> "${delayMs} ms"
    }
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = bg,
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .clickable(enabled = enabled, onClick = onClick),
    ) {
        Box(
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
            contentAlignment = Alignment.Center,
        ) {
            if (loading) {
                CircularProgressIndicator(
                    modifier = Modifier.size(12.dp),
                    strokeWidth = 1.8.dp,
                    color = MaterialTheme.colorScheme.primary,
                )
            } else {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelSmall.copy(
                        fontWeight = FontWeight.SemiBold,
                        fontFeatureSettings = "tnum",
                    ),
                    color = fg,
                    maxLines = 1,
                )
            }
        }
    }
}

@Composable
private fun ActiveFilterBadge(
    label: String,
    onClear: () -> Unit,
) {
    Surface(
        shape = CircleShape,
        color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
        modifier = Modifier
            .clip(CircleShape)
            .clickable(onClick = onClear),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            Icon(
                imageVector = Icons.Rounded.Close,
                contentDescription = "清除",
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(13.dp),
            )
        }
    }
}

private enum class ProxyFilter(val label: String) {
    All("全部"),
    Available("仅可用"),
    Untested("仅未测速"),
    Timeout("仅超时"),
    Selected("仅已选"),
    ;

    fun matches(proxy: ProxyItem): Boolean = when (this) {
        All -> true
        Available -> proxy.delayMs != null && proxy.delayMs > 0
        Untested -> proxy.delayMs == null
        Timeout -> proxy.delayMs != null && proxy.delayMs <= 0
        Selected -> proxy.selected
    }
}

private enum class ProxySortMode(val label: String) {
    Default("默认"),
    DelayAsc("延迟升序"),
    NameAsc("名称"),
    ;

    fun comparator(): Comparator<ProxyItem> {
        val collator = Collator.getInstance(Locale.getDefault())
        return when (this) {
            Default -> Comparator { _, _ -> 0 }
            DelayAsc -> Comparator { a, b ->
                val delayA = a.delayMs?.takeIf { it > 0 } ?: Int.MAX_VALUE
                val delayB = b.delayMs?.takeIf { it > 0 } ?: Int.MAX_VALUE
                val cmp = delayA.compareTo(delayB)
                if (cmp != 0) cmp else collator.compare(a.name, b.name)
            }
            NameAsc -> Comparator { a, b -> collator.compare(a.name, b.name) }
        }
    }
}

private fun ProxyGroupItem.normalizedType(): String {
    return type.trim().ifBlank { "Selector" }
}

private fun formatVisibleProxiesText(groups: List<ProxyGroupItem>): String {
    return buildString {
        groups.forEach { group ->
            appendLine("[${group.name}] (${group.normalizedType()})")
            group.proxies.forEach { proxy ->
                val delay = when {
                    proxy.delayMs == null -> "未测速"
                    proxy.delayMs <= 0 -> "超时"
                    else -> "${proxy.delayMs}ms"
                }
                val marker = if (proxy.selected) "* " else "  "
                appendLine("$marker${proxy.name} ($delay)")
            }
        }
    }.trimEnd()
}
