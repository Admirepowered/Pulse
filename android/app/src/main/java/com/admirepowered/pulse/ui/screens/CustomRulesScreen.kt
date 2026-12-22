package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowDropDown
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.LibraryAdd
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Sort
import androidx.compose.material.icons.rounded.UploadFile
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.CustomRuleItem
import com.admirepowered.pulse.ui.components.PulseCard
import com.admirepowered.pulse.ui.components.PulseCollapsibleSearchBar
import com.admirepowered.pulse.ui.components.PulseEmptyStateCard
import com.admirepowered.pulse.ui.components.PulseSubScreenHeader
import com.admirepowered.pulse.ui.theme.PulseThemeTokens

private val customRuleTypes = listOf(
    "DOMAIN",
    "DOMAIN-SUFFIX",
    "DOMAIN-KEYWORD",
    "IP-CIDR",
    "IP-CIDR6",
    "GEOIP",
    "GEOSITE",
    "MATCH",
)

@Composable
fun CustomRulesScreen(
    rules: List<CustomRuleItem>,
    policies: List<String>,
    loading: Boolean,
    saving: Boolean,
    message: String,
    onBack: () -> Unit,
    onAdd: () -> Unit,
    onImportText: (String) -> Unit,
    onImportFile: () -> Unit,
    onExportFile: (String) -> Unit,
    onUpdate: (Int, CustomRuleItem) -> Unit,
    onDuplicate: (Int) -> Unit,
    onMove: (Int, Int) -> Unit,
    onDelete: (Int) -> Unit,
    onSave: () -> Unit,
    onShare: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var deletingRule by remember { mutableStateOf<Pair<Int, CustomRuleItem>?>(null) }
    var moreMenuExpanded by remember { mutableStateOf(false) }

    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors

    val filteredRules = remember(rules, query) {
        val keyword = query.trim().lowercase()
        rules.mapIndexed { index, rule -> index to rule }
            .filter { (_, rule) ->
                keyword.isBlank() ||
                    listOf(rule.type, rule.payload, rule.proxy, if (rule.noResolve) "no-resolve" else "")
                        .any { it.lowercase().contains(keyword) }
            }
    }

    fun applyQuickSort(sortMode: CustomRuleSortMode) {
        val targetOrder = sortMode.sort(rules)
        val currentOrder = rules.indices.toMutableList()
        targetOrder.forEachIndexed { targetIndex, originalIndex ->
            val currentIndex = currentOrder.indexOf(originalIndex)
            if (currentIndex >= 0 && currentIndex != targetIndex) {
                onMove(currentIndex, targetIndex)
                val moved = currentOrder.removeAt(currentIndex)
                currentOrder.add(targetIndex, moved)
            }
        }
    }

    deletingRule?.let { (index, rule) ->
        AlertDialog(
            onDismissRequest = { deletingRule = null },
            title = { Text("删除自定义规则") },
            text = { Text("确定删除第 ${index + 1} 条规则「${rule.toRuleText()}」吗？") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDelete(index)
                        deletingRule = null
                    },
                ) {
                    Text("删除", color = palette.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { deletingRule = null }) { Text("取消") }
            },
        )
    }

    Box(modifier = modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            PulseSubScreenHeader(
                title = "自定义规则",
                subtitle = "保存后会优先注入到订阅规则之前",
                badge = "${rules.size}",
                onBack = onBack,
            ) {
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
                if (saving) {
                    CircularProgressIndicator(
                        modifier = Modifier
                            .padding(horizontal = 8.dp)
                            .size(18.dp),
                        strokeWidth = 2.dp,
                    )
                } else {
                    Surface(
                        shape = CircleShape,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .clip(CircleShape)
                            .clickable(enabled = !loading, onClick = onSave),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                            horizontalArrangement = Arrangement.spacedBy(4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                Icons.Rounded.Save,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onPrimary,
                                modifier = Modifier.size(16.dp),
                            )
                            Text(
                                text = "保存",
                                style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.SemiBold),
                                color = MaterialTheme.colorScheme.onPrimary,
                            )
                        }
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
                            text = { Text("从剪贴板导入") },
                            leadingIcon = { Icon(Icons.Rounded.ContentPaste, contentDescription = null) },
                            enabled = !loading && !saving,
                            onClick = {
                                moreMenuExpanded = false
                                onImportText(clipboard.getText()?.text.orEmpty())
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("从文件导入") },
                            leadingIcon = { Icon(Icons.Rounded.UploadFile, contentDescription = null) },
                            enabled = !loading && !saving,
                            onClick = {
                                moreMenuExpanded = false
                                onImportFile()
                            },
                        )
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text("复制全部规则") },
                            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                            enabled = filteredRules.isNotEmpty(),
                            onClick = {
                                moreMenuExpanded = false
                                clipboard.setText(AnnotatedString(filteredRules.map { it.second }.toClipboardText()))
                                Toast.makeText(context, "自定义规则已复制", Toast.LENGTH_SHORT).show()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("分享规则") },
                            leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                            enabled = filteredRules.isNotEmpty(),
                            onClick = {
                                moreMenuExpanded = false
                                onShare(filteredRules.map { it.second }.toClipboardText())
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("导出规则") },
                            leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
                            enabled = filteredRules.isNotEmpty(),
                            onClick = {
                                moreMenuExpanded = false
                                onExportFile(filteredRules.map { it.second }.toClipboardText())
                            },
                        )
                        if (rules.size > 1) {
                            HorizontalDivider()
                            CustomRuleSortMode.entries.forEach { mode ->
                                DropdownMenuItem(
                                    text = { Text(mode.label) },
                                    leadingIcon = { Icon(Icons.Rounded.Sort, contentDescription = null) },
                                    enabled = !loading && !saving,
                                    onClick = {
                                        moreMenuExpanded = false
                                        applyQuickSort(mode)
                                    },
                                )
                            }
                        }
                    }
                }
            }

            PulseCollapsibleSearchBar(
                visible = searchOpen,
                query = query,
                onQueryChange = { query = it },
                placeholder = "搜索类型、内容或策略",
            )

            LazyColumn(
                modifier = Modifier.weight(1f),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 92.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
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
                if (loading) {
                    item {
                        Box(modifier = Modifier.fillMaxWidth().padding(24.dp), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator()
                        }
                    }
                }
                if (!loading && filteredRules.isEmpty()) {
                    item {
                        PulseEmptyStateCard(
                            title = if (rules.isEmpty()) "暂无自定义规则" else "没有匹配的自定义规则",
                            subtitle = if (rules.isEmpty()) "点击右下角 + 添加自定义分流规则" else null,
                        )
                    }
                }
                itemsIndexed(filteredRules, key = { _, item -> item.second.id }) { _, item ->
                    val index = item.first
                    val rule = item.second
                    RuleEditorCard(
                        index = index,
                        rule = rule,
                        policies = policies,
                        canMoveUp = index > 0,
                        canMoveDown = index < rules.lastIndex,
                        onUpdate = { onUpdate(index, it) },
                        onDuplicate = { onDuplicate(index) },
                        onMoveUp = { onMove(index, index - 1) },
                        onMoveDown = { onMove(index, index + 1) },
                        onDelete = { deletingRule = index to rule },
                    )
                }
            }
        }

        FloatingActionButton(
            onClick = onAdd,
            shape = RoundedCornerShape(18.dp),
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 18.dp, bottom = 18.dp),
        ) {
            Icon(Icons.Rounded.Add, contentDescription = "添加规则", modifier = Modifier.size(26.dp))
        }
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun RuleEditorCard(
    index: Int,
    rule: CustomRuleItem,
    policies: List<String>,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
    onUpdate: (CustomRuleItem) -> Unit,
    onDuplicate: () -> Unit,
    onMoveUp: () -> Unit,
    onMoveDown: () -> Unit,
    onDelete: () -> Unit,
) {
    var menuExpanded by remember(rule.id) { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors

    PulseCard(shape = RoundedCornerShape(20.dp)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .combinedClickable(onClick = {}, onLongClick = { menuExpanded = true }),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Surface(
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                ) {
                    Text(
                        text = "#${index + 1}",
                        style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 3.dp),
                    )
                }
                TonalDropdownPill(
                    value = rule.type,
                    options = customRuleTypes,
                    onChoose = { type ->
                        onUpdate(rule.copy(type = type, payload = if (type == "MATCH") "" else rule.payload))
                    },
                    modifier = Modifier.weight(1f),
                )
                IconButton(onClick = onMoveUp, enabled = canMoveUp, modifier = Modifier.size(32.dp)) {
                    Icon(Icons.Rounded.ArrowUpward, contentDescription = "上移", modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = onMoveDown, enabled = canMoveDown, modifier = Modifier.size(32.dp)) {
                    Icon(Icons.Rounded.ArrowDownward, contentDescription = "下移", modifier = Modifier.size(18.dp))
                }
                IconButton(onClick = onDelete, modifier = Modifier.size(32.dp)) {
                    Icon(
                        Icons.Rounded.DeleteOutline,
                        contentDescription = "删除",
                        tint = palette.danger,
                        modifier = Modifier.size(18.dp),
                    )
                }
                DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                    DropdownMenuItem(
                        text = { Text("复制规则") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            clipboard.setText(AnnotatedString(rule.toRuleText()))
                            Toast.makeText(context, "自定义规则已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("复制为新规则") },
                        leadingIcon = { Icon(Icons.Rounded.LibraryAdd, contentDescription = null) },
                        onClick = {
                            menuExpanded = false
                            onDuplicate()
                        },
                    )
                }
            }

            OutlinedTextField(
                value = rule.payload,
                onValueChange = { onUpdate(rule.copy(payload = it)) },
                enabled = rule.type != "MATCH",
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                label = { Text(if (rule.type == "MATCH") "MATCH 无需内容" else "匹配内容") },
                placeholder = { Text("example.com / 1.1.1.0/24 / cn") },
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                TonalDropdownPill(
                    value = rule.proxy,
                    options = policies.ifEmpty { listOf("DIRECT", "REJECT") },
                    onChoose = { onUpdate(rule.copy(proxy = it)) },
                    modifier = Modifier.weight(1f),
                )
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = if (rule.noResolve) {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                    } else {
                        palette.tonalBlock
                    },
                    border = if (rule.noResolve) {
                        BorderStroke(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.45f))
                    } else {
                        null
                    },
                    modifier = Modifier
                        .clip(RoundedCornerShape(12.dp))
                        .clickable { onUpdate(rule.copy(noResolve = !rule.noResolve)) },
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (rule.noResolve) {
                            Icon(
                                Icons.Rounded.Check,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(14.dp),
                            )
                        }
                        Text(
                            text = "no-resolve",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (rule.noResolve) MaterialTheme.colorScheme.primary else palette.mutedText,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun TonalDropdownPill(
    value: String,
    options: List<String>,
    onChoose: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    var expanded by remember { mutableStateOf(false) }
    val palette = PulseThemeTokens.colors
    Box(modifier = modifier) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = palette.tonalBlock,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .clickable { expanded = true },
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = value.ifBlank { options.firstOrNull().orEmpty() },
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                Icon(
                    Icons.Rounded.ArrowDropDown,
                    contentDescription = null,
                    tint = palette.mutedText,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            options.forEach { option ->
                DropdownMenuItem(
                    text = { Text(option) },
                    onClick = {
                        expanded = false
                        onChoose(option)
                    },
                )
            }
        }
    }
}

private fun List<CustomRuleItem>.toClipboardText(): String = joinToString("\n") { it.toRuleText() }

private fun CustomRuleItem.toRuleText(): String {
    return buildList {
        add(type.ifBlank { "MATCH" })
        if (type != "MATCH" && payload.isNotBlank()) add(payload)
        add(proxy.ifBlank { "DIRECT" })
        if (noResolve) add("no-resolve")
    }.joinToString(",")
}

private enum class CustomRuleSortMode(val label: String) {
    Type("按类型排序"),
    Policy("按策略排序"),
    Payload("按内容排序"),
}

private fun CustomRuleSortMode.sort(rules: List<CustomRuleItem>): List<Int> {
    return rules.mapIndexed { index, rule -> index to rule }
        .sortedWith(
            when (this) {
                CustomRuleSortMode.Type -> compareBy<Pair<Int, CustomRuleItem>> { it.second.type.ifBlank { "MATCH" } }
                    .thenBy { it.second.payload }
                    .thenBy { it.first }
                CustomRuleSortMode.Policy -> compareBy<Pair<Int, CustomRuleItem>> { it.second.proxy.ifBlank { "DIRECT" } }
                    .thenBy { it.second.type.ifBlank { "MATCH" } }
                    .thenBy { it.first }
                CustomRuleSortMode.Payload -> compareBy<Pair<Int, CustomRuleItem>> { it.second.payload.ifBlank { "MATCH" } }
                    .thenBy { it.second.type.ifBlank { "MATCH" } }
                    .thenBy { it.first }
            },
        )
        .map { it.first }
}
