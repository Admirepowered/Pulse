package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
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
import androidx.compose.material.icons.automirrored.rounded.ListAlt
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.ProviderItem
import com.admirepowered.pulse.ui.ProviderKind
import com.admirepowered.pulse.ui.components.ConnectedSegmentedBar
import com.admirepowered.pulse.ui.components.PulseBadgePill
import com.admirepowered.pulse.ui.components.PulseCollapsibleSearchBar
import com.admirepowered.pulse.ui.components.PulseEmptyStateCard
import com.admirepowered.pulse.ui.components.PulseSubScreenHeader
import com.admirepowered.pulse.ui.components.PulseTonalIcon
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens
import java.text.Collator
import java.util.Locale

@OptIn(ExperimentalFoundationApi::class)
@Composable
fun ProvidersScreen(
    providers: List<ProviderItem>,
    loading: Boolean,
    updatingProviderName: String?,
    message: String,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    onUpdateProvider: (String, ProviderKind) -> Unit,
    onUpdateAllProviders: () -> Unit,
    onUpdateProviders: (List<ProviderItem>) -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var filter by rememberSaveable { mutableStateOf(ProviderFilter.All) }
    var sortMode by rememberSaveable { mutableStateOf(ProviderSortMode.Default) }
    var moreMenuExpanded by remember { mutableStateOf(false) }

    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors

    val queryMatched = remember(providers, query) {
        val value = query.trim().lowercase()
        providers.filter { provider ->
            value.isBlank() || listOf(provider.name, provider.kind.label, provider.vehicle, provider.updatedAt)
                .any { it.lowercase().contains(value) }
        }
    }
    val filteredProviders = remember(queryMatched, filter, sortMode) {
        queryMatched.filter { provider ->
            when (filter) {
                ProviderFilter.All -> true
                ProviderFilter.Proxy -> provider.kind == ProviderKind.Proxy
                ProviderFilter.Rule -> provider.kind == ProviderKind.Rule
            }
        }.sortedWith(sortMode.comparator())
    }

    Column(modifier = modifier.fillMaxSize()) {
        PulseSubScreenHeader(
            title = "提供者",
            badge = "${filteredProviders.size}/${providers.size}",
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
            IconButton(
                onClick = {
                    if (searchOpen && query.isNotBlank()) query = "" else searchOpen = !searchOpen
                },
            ) {
                Icon(
                    imageVector = if (searchOpen) Icons.Rounded.Close else Icons.Rounded.Search,
                    contentDescription = "搜索提供者",
                )
            }
            IconButton(
                onClick = onUpdateAllProviders,
                enabled = providers.isNotEmpty() && !loading && updatingProviderName == null,
            ) {
                if (updatingProviderName == ALL_PROVIDERS_UPDATE_KEY) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Rounded.Sync, contentDescription = "全部更新")
                }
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
                        text = { Text("刷新列表") },
                        leadingIcon = { Icon(Icons.Rounded.Refresh, contentDescription = null) },
                        enabled = !loading,
                        onClick = {
                            moreMenuExpanded = false
                            onRefresh()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("更新当前筛选 (${filteredProviders.size})") },
                        leadingIcon = { Icon(Icons.Rounded.Sync, contentDescription = null) },
                        enabled = filteredProviders.isNotEmpty() && !loading && updatingProviderName == null,
                        onClick = {
                            moreMenuExpanded = false
                            onUpdateProviders(filteredProviders)
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("复制当前列表") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        enabled = filteredProviders.isNotEmpty(),
                        onClick = {
                            moreMenuExpanded = false
                            clipboard.setText(AnnotatedString(filteredProviders.toClipboardText()))
                            Toast.makeText(context, "当前提供者已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    HorizontalDivider()
                    ProviderSortMode.entries.forEach { item ->
                        DropdownMenuItem(
                            text = { Text("排序: ${item.label}") },
                            trailingIcon = {
                                if (sortMode == item) {
                                    Icon(Icons.Rounded.Check, contentDescription = null, modifier = Modifier.size(18.dp))
                                }
                            },
                            onClick = {
                                sortMode = item
                                moreMenuExpanded = false
                            },
                        )
                    }
                }
            }
        }

        PulseCollapsibleSearchBar(
            visible = searchOpen,
            query = query,
            onQueryChange = { query = it },
            placeholder = "搜索提供者名称、来源或时间",
        )

        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item {
                ConnectedSegmentedBar(
                    items = ProviderFilter.entries,
                    selected = filter,
                    onSelect = { filter = it },
                    labelOf = { item ->
                        val count = when (item) {
                            ProviderFilter.All -> queryMatched.size
                            ProviderFilter.Proxy -> queryMatched.count { it.kind == ProviderKind.Proxy }
                            ProviderFilter.Rule -> queryMatched.count { it.kind == ProviderKind.Rule }
                        }
                        "${item.label} ($count)"
                    },
                )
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

            if (!loading && filteredProviders.isEmpty()) {
                item {
                    PulseEmptyStateCard(
                        title = if (query.isBlank() && filter == ProviderFilter.All) "暂无提供者" else "没有匹配的提供者",
                    )
                }
            }

            items(filteredProviders, key = { "${it.kind.name}:${it.name}" }) { provider ->
                var providerMenuExpanded by remember(provider.kind, provider.name) { mutableStateOf(false) }
                val isUpdating = updatingProviderName == provider.updateKey()
                val isProxy = provider.kind == ProviderKind.Proxy
                val accent = if (isProxy) MaterialTheme.colorScheme.primary else palette.uploadAccent

                Box {
                    Surface(
                        shape = RoundedCornerShape(20.dp),
                        color = adaptiveCardColor(),
                        border = BorderStroke(1.dp, palette.cardBorder),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(20.dp))
                            .combinedClickable(
                                onClick = {},
                                onLongClick = { providerMenuExpanded = true },
                            ),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 13.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            PulseTonalIcon(
                                icon = if (isProxy) Icons.Rounded.Dns else Icons.AutoMirrored.Rounded.ListAlt,
                                tint = accent,
                                containerColor = accent.copy(alpha = 0.13f),
                            )
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(5.dp),
                            ) {
                                Text(
                                    text = provider.name,
                                    style = MaterialTheme.typography.titleMedium,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    PulseBadgePill(
                                        text = provider.countLabel(),
                                        containerColor = accent.copy(alpha = 0.12f),
                                        contentColor = accent,
                                    )
                                    if (provider.vehicle.isNotBlank()) {
                                        PulseBadgePill(text = provider.vehicle)
                                    }
                                }
                                Text(
                                    text = provider.updatedAt.ifBlank { "未提供更新时间" },
                                    style = MaterialTheme.typography.labelSmall,
                                    color = palette.mutedText,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            if (isUpdating) {
                                CircularProgressIndicator(
                                    modifier = Modifier
                                        .padding(horizontal = 8.dp)
                                        .size(20.dp),
                                    strokeWidth = 2.dp,
                                )
                            } else {
                                IconButton(
                                    onClick = { onUpdateProvider(provider.name, provider.kind) },
                                    enabled = updatingProviderName == null,
                                ) {
                                    Icon(Icons.Rounded.Refresh, contentDescription = "更新提供者")
                                }
                            }
                        }
                    }

                    DropdownMenu(
                        expanded = providerMenuExpanded,
                        onDismissRequest = { providerMenuExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("更新提供者") },
                            leadingIcon = { Icon(Icons.Rounded.Refresh, contentDescription = null) },
                            enabled = updatingProviderName == null,
                            onClick = {
                                providerMenuExpanded = false
                                onUpdateProvider(provider.name, provider.kind)
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("复制信息") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                providerMenuExpanded = false
                                clipboard.setText(AnnotatedString(provider.toClipboardLine()))
                                Toast.makeText(context, "提供者信息已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("复制名称") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                providerMenuExpanded = false
                                clipboard.setText(AnnotatedString(provider.name))
                                Toast.makeText(context, "提供者名称已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                    }
                }
            }
        }
    }
}

private fun ProviderItem.countLabel(): String = when (kind) {
    ProviderKind.Proxy -> "$count 节点"
    ProviderKind.Rule -> "$count 规则"
}

private fun ProviderItem.updateKey(): String = "${kind.name}:$name"

private fun List<ProviderItem>.toClipboardText(): String = joinToString("\n") { it.toClipboardLine() }

private fun ProviderItem.toClipboardLine(): String {
    return listOf(
        name,
        kind.label,
        countLabel(),
        updatedAt.ifBlank { "未提供更新时间" },
        vehicle.ifBlank { "未知来源" },
    ).joinToString(" / ")
}

private enum class ProviderFilter(val label: String) {
    All("全部"),
    Proxy("代理"),
    Rule("规则"),
}

private enum class ProviderSortMode(val label: String) {
    Default("默认"),
    NameAsc("名称↑"),
    NameDesc("名称↓"),
    UpdatedDesc("最近更新"),
    CountDesc("数量高→低"),
    CountAsc("数量低→高"),
}

private fun ProviderSortMode.comparator(): Comparator<ProviderItem> {
    val collator = Collator.getInstance(Locale.getDefault())
    val nameComparator = Comparator<ProviderItem> { left, right -> collator.compare(left.name, right.name) }
    return when (this) {
        ProviderSortMode.Default -> Comparator { _, _ -> 0 }
        ProviderSortMode.NameAsc -> nameComparator
        ProviderSortMode.NameDesc -> nameComparator.reversed()
        ProviderSortMode.UpdatedDesc -> compareByDescending { it.updatedAt }
        ProviderSortMode.CountDesc -> compareByDescending { it.count }
        ProviderSortMode.CountAsc -> compareBy { it.count }
    }
}

private const val ALL_PROVIDERS_UPDATE_KEY = "__all_providers__"
