package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.EditNote
import androidx.compose.material.icons.rounded.FilterAlt
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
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
import com.admirepowered.pulse.ui.RuleItem
import com.admirepowered.pulse.ui.components.PulseBadgePill
import com.admirepowered.pulse.ui.components.PulseCollapsibleSearchBar
import com.admirepowered.pulse.ui.components.PulseEmptyStateCard
import com.admirepowered.pulse.ui.components.PulseFilterPill
import com.admirepowered.pulse.ui.components.PulseRemovableChip
import com.admirepowered.pulse.ui.components.PulseSubScreenHeader
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens
import java.text.Collator
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class, ExperimentalFoundationApi::class)
@Composable
fun RulesScreen(
    rules: List<RuleItem>,
    loading: Boolean,
    message: String,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    onOpenCustomRules: () -> Unit,
    onShare: (String) -> Unit,
    onExportFile: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var selectedType by rememberSaveable { mutableStateOf("全部") }
    var selectedPolicy by rememberSaveable { mutableStateOf("全部策略") }
    var sortMode by rememberSaveable { mutableStateOf(RuleSortMode.Default) }
    var showFilterSheet by remember { mutableStateOf(false) }
    var overflowMenuExpanded by remember { mutableStateOf(false) }

    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors

    val ruleTypes = remember(rules) {
        listOf("全部") + rules.map { it.type.ifBlank { "MATCH" } }.distinct().sorted()
    }
    val rulePolicies = remember(rules) {
        listOf("全部策略") + rules.map { it.proxy.ifBlank { "DIRECT" } }.distinct().sorted()
    }
    val filteredRules = remember(rules, query, selectedType, selectedPolicy, sortMode) {
        val value = query.trim().lowercase()
        rules.filter { rule ->
            val type = rule.type.ifBlank { "MATCH" }
            val policy = rule.proxy.ifBlank { "DIRECT" }
            val matchesQuery = value.isBlank() ||
                listOf(rule.type, rule.payload, rule.proxy).any { it.lowercase().contains(value) }
            matchesQuery &&
                (selectedType == "全部" || type == selectedType) &&
                (selectedPolicy == "全部策略" || policy == selectedPolicy)
        }.sortedWith(sortMode.comparator())
    }
    val hasActiveFilters = selectedType != "全部" || selectedPolicy != "全部策略" || sortMode != RuleSortMode.Default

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
                        TextButton(
                            onClick = {
                                selectedType = "全部"
                                selectedPolicy = "全部策略"
                                sortMode = RuleSortMode.Default
                            },
                        ) {
                            Text("重置全部")
                        }
                    }
                }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("排序方式", style = MaterialTheme.typography.labelLarge, color = palette.mutedText)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        RuleSortMode.entries.forEach { item ->
                            PulseFilterPill(
                                label = item.label,
                                selected = sortMode == item,
                                onClick = { sortMode = item },
                            )
                        }
                    }
                }
                if (ruleTypes.size > 1) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("规则类型", style = MaterialTheme.typography.labelLarge, color = palette.mutedText)
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            ruleTypes.forEach { type ->
                                PulseFilterPill(
                                    label = type,
                                    selected = selectedType == type,
                                    onClick = { selectedType = type },
                                )
                            }
                        }
                    }
                }
                if (rulePolicies.size > 1) {
                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("出站策略", style = MaterialTheme.typography.labelLarge, color = palette.mutedText)
                        FlowRow(
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            rulePolicies.forEach { policy ->
                                PulseFilterPill(
                                    label = policy,
                                    selected = selectedPolicy == policy,
                                    onClick = { selectedPolicy = policy },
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
            title = "规则",
            badge = "${filteredRules.size}/${rules.size}",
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
            IconButton(onClick = onOpenCustomRules) {
                Icon(Icons.Rounded.EditNote, contentDescription = "自定义规则")
            }
            IconButton(
                onClick = {
                    if (searchOpen && query.isNotBlank()) query = "" else searchOpen = !searchOpen
                },
            ) {
                Icon(
                    imageVector = if (searchOpen) Icons.Rounded.Close else Icons.Rounded.Search,
                    contentDescription = "搜索规则",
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
                        text = { Text("刷新规则") },
                        leadingIcon = { Icon(Icons.Rounded.Refresh, contentDescription = null) },
                        enabled = !loading,
                        onClick = {
                            overflowMenuExpanded = false
                            onRefresh()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("复制当前规则") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        enabled = filteredRules.isNotEmpty(),
                        onClick = {
                            overflowMenuExpanded = false
                            clipboard.setText(AnnotatedString(filteredRules.toClipboardText()))
                            Toast.makeText(context, "当前规则已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("分享当前规则") },
                        leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                        enabled = filteredRules.isNotEmpty(),
                        onClick = {
                            overflowMenuExpanded = false
                            onShare(filteredRules.toClipboardText())
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("导出当前规则") },
                        leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
                        enabled = filteredRules.isNotEmpty(),
                        onClick = {
                            overflowMenuExpanded = false
                            onExportFile(filteredRules.toClipboardText())
                        },
                    )
                }
            }
        }

        PulseCollapsibleSearchBar(
            visible = searchOpen,
            query = query,
            onQueryChange = { query = it },
            placeholder = "搜索规则类型、域名或策略",
        )

        if (hasActiveFilters) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (selectedType != "全部") {
                    PulseRemovableChip("类型: $selectedType") { selectedType = "全部" }
                }
                if (selectedPolicy != "全部策略") {
                    PulseRemovableChip("策略: $selectedPolicy") { selectedPolicy = "全部策略" }
                }
                if (sortMode != RuleSortMode.Default) {
                    PulseRemovableChip("排序: ${sortMode.label}") { sortMode = RuleSortMode.Default }
                }
            }
        }

        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 28.dp),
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
            if (!loading && filteredRules.isEmpty()) {
                item {
                    PulseEmptyStateCard(
                        title = if (query.isBlank() && !hasActiveFilters) "暂无规则" else "没有匹配的规则",
                    )
                }
            }
            itemsIndexed(filteredRules, key = { index, item -> "${item.type}-${item.payload}-$index" }) { _, rule ->
                var ruleMenuExpanded by remember(rule.type, rule.payload, rule.proxy) { mutableStateOf(false) }
                val policyUpper = rule.proxy.trim().uppercase()
                val (policyBg, policyFg) = when {
                    policyUpper == "DIRECT" -> palette.successContainer to palette.success
                    policyUpper == "REJECT" || policyUpper == "REJECT-DROP" -> palette.dangerContainer to palette.danger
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
                                onLongClick = { ruleMenuExpanded = true },
                            ),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalArrangement = Arrangement.spacedBy(7.dp),
                        ) {
                            Text(
                                text = rule.payload.ifBlank { "MATCH" },
                                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
                                maxLines = 2,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                PulseBadgePill(text = rule.type.ifBlank { "MATCH" })
                                PulseBadgePill(
                                    text = rule.proxy.ifBlank { "DIRECT" },
                                    containerColor = policyBg,
                                    contentColor = policyFg,
                                )
                            }
                        }
                    }

                    DropdownMenu(
                        expanded = ruleMenuExpanded,
                        onDismissRequest = { ruleMenuExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("复制完整规则") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                ruleMenuExpanded = false
                                clipboard.setText(AnnotatedString(rule.toRuleLine()))
                                Toast.makeText(context, "规则已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("复制匹配内容") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            onClick = {
                                ruleMenuExpanded = false
                                clipboard.setText(AnnotatedString(rule.payload.ifBlank { "MATCH" }))
                                Toast.makeText(context, "规则内容已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("筛选同类型") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                ruleMenuExpanded = false
                                selectedType = rule.type.ifBlank { "MATCH" }
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("筛选同策略") },
                            leadingIcon = { Icon(Icons.Rounded.FilterAlt, contentDescription = null) },
                            onClick = {
                                ruleMenuExpanded = false
                                selectedPolicy = rule.proxy.ifBlank { "DIRECT" }
                            },
                        )
                    }
                }
            }
        }
    }
}

private fun List<RuleItem>.toClipboardText(): String {
    return joinToString("\n") { rule -> rule.toRuleLine() }
}

private fun RuleItem.toRuleLine(): String {
    return listOf(type, payload, proxy)
        .filter { it.isNotBlank() }
        .joinToString(",")
}

private enum class RuleSortMode(val label: String) {
    Default("默认"),
    PayloadAsc("内容↑"),
    PayloadDesc("内容↓"),
    TypeAsc("类型↑"),
    TypeDesc("类型↓"),
    PolicyAsc("策略↑"),
    PolicyDesc("策略↓"),
}

private fun RuleSortMode.comparator(): Comparator<RuleItem> {
    val collator = Collator.getInstance(Locale.getDefault())
    fun compareText(left: String, right: String): Int = collator.compare(left, right)
    return when (this) {
        RuleSortMode.Default -> Comparator { _, _ -> 0 }
        RuleSortMode.PayloadAsc -> Comparator { l, r -> compareText(l.payload.ifBlank { "MATCH" }, r.payload.ifBlank { "MATCH" }) }
        RuleSortMode.PayloadDesc -> Comparator { l, r -> compareText(r.payload.ifBlank { "MATCH" }, l.payload.ifBlank { "MATCH" }) }
        RuleSortMode.TypeAsc -> Comparator { l, r -> compareText(l.type.ifBlank { "MATCH" }, r.type.ifBlank { "MATCH" }) }
        RuleSortMode.TypeDesc -> Comparator { l, r -> compareText(r.type.ifBlank { "MATCH" }, l.type.ifBlank { "MATCH" }) }
        RuleSortMode.PolicyAsc -> Comparator { l, r -> compareText(l.proxy.ifBlank { "DIRECT" }, r.proxy.ifBlank { "DIRECT" }) }
        RuleSortMode.PolicyDesc -> Comparator { l, r -> compareText(r.proxy.ifBlank { "DIRECT" }, l.proxy.ifBlank { "DIRECT" }) }
    }
}
