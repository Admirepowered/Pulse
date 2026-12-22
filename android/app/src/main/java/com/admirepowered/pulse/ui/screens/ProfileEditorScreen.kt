package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Redo
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Save
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.components.PulseActionPill
import com.admirepowered.pulse.ui.components.PulseBadgePill
import com.admirepowered.pulse.ui.components.PulseCard
import com.admirepowered.pulse.ui.components.PulseSubScreenHeader
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens

@Composable
fun ProfileEditorScreen(
    title: String,
    content: String,
    loading: Boolean,
    saving: Boolean,
    message: String,
    onContentChange: (String) -> Unit,
    onSave: () -> Unit,
    onShare: (String) -> Unit,
    onExportFile: (String) -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors
    var searchQuery by remember { mutableStateOf("") }
    var searchIndex by remember { mutableStateOf(0) }
    var jumpLineText by remember { mutableStateOf("") }
    var toolsOpen by rememberSaveable { mutableStateOf(false) }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var moreMenuExpanded by remember { mutableStateOf(false) }
    var editorValue by remember {
        mutableStateOf(TextFieldValue(content, selection = TextRange(content.length)))
    }
    var undoStack by remember { mutableStateOf<List<TextFieldValue>>(emptyList()) }
    var redoStack by remember { mutableStateOf<List<TextFieldValue>>(emptyList()) }
    LaunchedEffect(content) {
        if (content != editorValue.text) {
            editorValue = TextFieldValue(content, selection = TextRange(content.length))
            undoStack = emptyList()
            redoStack = emptyList()
        }
    }
    val editorText = editorValue.text
    val cursorStatus = remember(editorText, editorValue.selection) {
        editorText.editorCursorStatus(editorValue.selection.start)
    }
    val searchMatches = remember(editorText, searchQuery) {
        editorText.searchMatches(searchQuery)
    }
    val largeContent = remember(editorText) {
        editorText.length > LARGE_EDITOR_HIGHLIGHT_LIMIT || editorText.count { it == '\n' } > LARGE_EDITOR_LINE_LIMIT
    }
    LaunchedEffect(searchMatches) {
        searchIndex = if (searchMatches.isEmpty()) 0 else searchIndex.coerceIn(0, searchMatches.lastIndex)
    }
    val yamlHighlight = rememberYamlHighlightTransformation(
        searchMatches = if (largeContent) emptyList() else searchMatches,
        activeSearchIndex = searchIndex,
        enabled = !largeContent,
    )
    fun applyEditorValue(updated: TextFieldValue) {
        if (updated == editorValue) return
        if (updated.text != editorValue.text) {
            undoStack = (undoStack + editorValue).takeLast(80)
            redoStack = emptyList()
        }
        editorValue = updated
        onContentChange(updated.text)
    }
    fun undoEdit() {
        val previous = undoStack.lastOrNull() ?: return
        undoStack = undoStack.dropLast(1)
        redoStack = (redoStack + editorValue).takeLast(80)
        editorValue = previous
        onContentChange(previous.text)
    }
    fun redoEdit() {
        val next = redoStack.lastOrNull() ?: return
        redoStack = redoStack.dropLast(1)
        undoStack = (undoStack + editorValue).takeLast(80)
        editorValue = next
        onContentChange(next.text)
    }
    fun insertSnippet(snippet: String) {
        applyEditorValue(editorValue.insertYamlSnippet(snippet))
    }
    fun applyEditorAction(action: (TextFieldValue) -> TextFieldValue) {
        applyEditorValue(action(editorValue))
    }
    fun jumpSearch(delta: Int) {
        if (searchMatches.isEmpty()) return
        val nextIndex = Math.floorMod(searchIndex + delta, searchMatches.size)
        searchIndex = nextIndex
        val range = searchMatches[nextIndex]
        editorValue = editorValue.copy(selection = TextRange(range.first, range.last))
    }
    fun jumpToLine() {
        val requestedLine = jumpLineText.toIntOrNull() ?: return
        val offset = editorText.offsetForLine(requestedLine)
        editorValue = editorValue.copy(selection = TextRange(offset))
    }
    val diagnostics = remember(editorText, largeContent) {
        if (largeContent) emptyList() else editorText.yamlDiagnostics()
    }

    Column(modifier = modifier.fillMaxSize()) {
        PulseSubScreenHeader(
            title = "编辑配置",
            subtitle = title.ifBlank { "Profile" },
            onBack = onBack,
        ) {
            IconButton(onClick = { undoEdit() }, enabled = !loading && !saving && undoStack.isNotEmpty()) {
                Icon(Icons.AutoMirrored.Rounded.Undo, contentDescription = "撤销")
            }
            IconButton(onClick = { redoEdit() }, enabled = !loading && !saving && redoStack.isNotEmpty()) {
                Icon(Icons.AutoMirrored.Rounded.Redo, contentDescription = "重做")
            }
            IconButton(onClick = { searchOpen = !searchOpen }) {
                Icon(
                    imageVector = if (searchOpen) Icons.Rounded.Close else Icons.Rounded.Search,
                    contentDescription = "查找",
                )
            }
            if (saving) {
                CircularProgressIndicator(modifier = Modifier.padding(horizontal = 6.dp).size(18.dp), strokeWidth = 2.dp)
            } else {
                Surface(
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier
                        .clip(CircleShape)
                        .clickable(enabled = !loading && editorText.isNotBlank(), onClick = onSave),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Icon(
                            Icons.Rounded.Save,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.size(15.dp),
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
                DropdownMenu(expanded = moreMenuExpanded, onDismissRequest = { moreMenuExpanded = false }) {
                    DropdownMenuItem(
                        text = { Text(if (toolsOpen) "隐藏代码辅助栏" else "显示代码辅助栏") },
                        leadingIcon = { Icon(Icons.Rounded.Code, contentDescription = null) },
                        onClick = {
                            toolsOpen = !toolsOpen
                            moreMenuExpanded = false
                        },
                    )
                    HorizontalDivider()
                    DropdownMenuItem(
                        text = { Text("复制配置") },
                        leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
                        enabled = !loading && editorText.isNotBlank(),
                        onClick = {
                            moreMenuExpanded = false
                            clipboard.setText(AnnotatedString(editorText))
                            Toast.makeText(context, "配置已复制", Toast.LENGTH_SHORT).show()
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("分享配置") },
                        leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
                        enabled = !loading && editorText.isNotBlank(),
                        onClick = {
                            moreMenuExpanded = false
                            onShare(editorText)
                        },
                    )
                    DropdownMenuItem(
                        text = { Text("导出配置") },
                        leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
                        enabled = !loading && editorText.isNotBlank(),
                        onClick = {
                            moreMenuExpanded = false
                            onExportFile(editorText)
                        },
                    )
                }
            }
        }

        LazyColumn(
            modifier = Modifier.weight(1f),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 28.dp),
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
            if (!loading && largeContent) {
                item {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = palette.warningContainer,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = "配置较大，已自动关闭实时高亮和基础检查以保持流畅。",
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.warning,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        )
                    }
                }
            }
            if (!loading && diagnostics.isNotEmpty()) {
                item {
                    PulseCard(
                        shape = RoundedCornerShape(18.dp),
                        containerColor = palette.dangerContainer.copy(alpha = 0.55f),
                        borderColor = palette.danger.copy(alpha = 0.35f),
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = "基础检查发现 ${diagnostics.size} 个提示",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = palette.danger,
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    PulseBadgePill(
                                        text = "复制",
                                        containerColor = adaptiveCardColor(),
                                        contentColor = MaterialTheme.colorScheme.onSurface,
                                        onClick = {
                                            clipboard.setText(AnnotatedString(diagnostics.toDiagnosticsText(title)))
                                            Toast.makeText(context, "诊断已复制", Toast.LENGTH_SHORT).show()
                                        },
                                    )
                                    PulseBadgePill(
                                        text = "分享",
                                        containerColor = adaptiveCardColor(),
                                        contentColor = MaterialTheme.colorScheme.onSurface,
                                        onClick = { onShare(diagnostics.toDiagnosticsText(title)) },
                                    )
                                }
                            }
                            diagnostics.take(4).forEach { diagnostic ->
                                Text(
                                    text = diagnostic,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
            if (!loading) {
                item {
                    AnimatedVisibility(visible = searchOpen || searchQuery.isNotBlank()) {
                        PulseCard(shape = RoundedCornerShape(18.dp)) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    OutlinedTextField(
                                        value = searchQuery,
                                        onValueChange = {
                                            searchQuery = it
                                            searchIndex = 0
                                        },
                                        modifier = Modifier.weight(1f),
                                        singleLine = true,
                                        shape = RoundedCornerShape(14.dp),
                                        placeholder = { Text("搜索配置内容") },
                                        trailingIcon = {
                                            if (searchQuery.isNotBlank()) {
                                                IconButton(onClick = { searchQuery = ""; searchIndex = 0 }) {
                                                    Icon(Icons.Rounded.Close, contentDescription = "清空", modifier = Modifier.size(18.dp))
                                                }
                                            }
                                        },
                                    )
                                    IconButton(onClick = { jumpSearch(-1) }, enabled = searchMatches.isNotEmpty()) {
                                        Icon(Icons.Rounded.KeyboardArrowUp, contentDescription = "上一个")
                                    }
                                    IconButton(onClick = { jumpSearch(1) }, enabled = searchMatches.isNotEmpty()) {
                                        Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = "下一个")
                                    }
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    OutlinedTextField(
                                        value = jumpLineText,
                                        onValueChange = { jumpLineText = it.filter(Char::isDigit).take(6) },
                                        modifier = Modifier.weight(1f),
                                        singleLine = true,
                                        shape = RoundedCornerShape(14.dp),
                                        placeholder = { Text("跳转行号 (1 - ${cursorStatus.totalLines})") },
                                    )
                                    PulseActionPill(
                                        label = "跳转",
                                        enabled = jumpLineText.toIntOrNull() != null,
                                        containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                                        contentColor = MaterialTheme.colorScheme.primary,
                                        onClick = { jumpToLine() },
                                    )
                                }
                            }
                        }
                    }
                }

                // Compact status + quick formatting bar
                item {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        PulseBadgePill(text = "行 ${cursorStatus.line} · 列 ${cursorStatus.column}")
                        PulseBadgePill(text = "${cursorStatus.totalLines} 行")
                        PulseBadgePill(
                            text = "缩进",
                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                            contentColor = MaterialTheme.colorScheme.primary,
                            onClick = { applyEditorAction { it.indentSelectedYamlLines() } },
                        )
                        PulseBadgePill(
                            text = "反缩进",
                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                            contentColor = MaterialTheme.colorScheme.primary,
                            onClick = { applyEditorAction { it.outdentSelectedYamlLines() } },
                        )
                        PulseBadgePill(
                            text = "注释",
                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                            contentColor = MaterialTheme.colorScheme.primary,
                            onClick = { applyEditorAction { it.toggleYamlComment() } },
                        )
                        PulseBadgePill(
                            text = "清理空白",
                            onClick = { applyEditorAction { it.cleanYamlWhitespace() } },
                        )
                        PulseBadgePill(
                            text = if (toolsOpen) "收起片段" else "插入片段",
                            onClick = { toolsOpen = !toolsOpen },
                        )
                    }
                }

                if (toolsOpen) {
                    item {
                        PulseCard(shape = RoundedCornerShape(18.dp)) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text("常用片段", style = MaterialTheme.typography.labelMedium, color = palette.mutedText)
                                Row(
                                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    yamlSnippets.forEach { snippet ->
                                        PulseBadgePill(
                                            text = snippet.label,
                                            containerColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.12f),
                                            contentColor = MaterialTheme.colorScheme.primary,
                                            onClick = { insertSnippet(snippet.text) },
                                        )
                                    }
                                }
                                Text("关键词补全", style = MaterialTheme.typography.labelMedium, color = palette.mutedText)
                                Row(
                                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                ) {
                                    yamlCompletions.forEach { completion ->
                                        PulseBadgePill(
                                            text = completion.label,
                                            onClick = { insertSnippet(completion.text) },
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
            item {
                if (loading) {
                    Box(modifier = Modifier.fillMaxWidth().padding(32.dp), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator()
                    }
                } else {
                    OutlinedTextField(
                        value = editorValue,
                        onValueChange = { applyEditorValue(it) },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = 520.dp),
                        shape = RoundedCornerShape(20.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            unfocusedContainerColor = adaptiveCardColor(),
                            focusedContainerColor = adaptiveCardColor(),
                            unfocusedBorderColor = palette.cardBorder,
                        ),
                        textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        visualTransformation = yamlHighlight,
                        minLines = 24,
                    )
                }
            }
        }
    }
}

private data class YamlSnippet(
    val label: String,
    val text: String,
)

private data class EditorCursorStatus(
    val line: Int,
    val column: Int,
    val totalLines: Int,
    val characters: Int,
)

private fun List<String>.toDiagnosticsText(title: String): String {
    return buildString {
        appendLine("Pulse Android YAML 诊断")
        appendLine("配置: ${title.ifBlank { "Profile" }}")
        appendLine("提示数: $size")
        forEachIndexed { index, item ->
            appendLine("${index + 1}. $item")
        }
    }.trimEnd()
}

private fun String.editorCursorStatus(selectionStart: Int): EditorCursorStatus {
    val cursor = selectionStart.coerceIn(0, length)
    var line = 1
    var lineStart = 0
    for (index in 0 until cursor) {
        if (this[index] == '\n') {
            line += 1
            lineStart = index + 1
        }
    }
    val totalLines = if (isEmpty()) 1 else count { it == '\n' } + 1
    return EditorCursorStatus(
        line = line,
        column = cursor - lineStart + 1,
        totalLines = totalLines,
        characters = length,
    )
}

private fun String.offsetForLine(line: Int): Int {
    val targetLine = line.coerceAtLeast(1)
    var currentLine = 1
    indices.forEach { index ->
        if (currentLine == targetLine) return index
        if (this[index] == '\n') currentLine += 1
    }
    return length
}

private fun String.currentYamlLine(selectionStart: Int): String {
    if (isEmpty()) return ""
    val cursor = selectionStart.coerceIn(0, length)
    val lineStart = lastIndexOf('\n', (cursor - 1).coerceAtLeast(0)).let { if (it < 0) 0 else it + 1 }
    val lineEnd = indexOf('\n', cursor).let { if (it < 0) length else it }
    return substring(lineStart, lineEnd)
}

private val yamlSnippets = listOf(
    YamlSnippet("proxies", "proxies:\n  - name: proxy-name\n    type: ss\n"),
    YamlSnippet("proxy-groups", "proxy-groups:\n  - name: Proxy\n    type: select\n    proxies:\n      - DIRECT\n"),
    YamlSnippet("rules", "rules:\n  - MATCH,DIRECT\n"),
    YamlSnippet("dns", "dns:\n  enable: true\n  enhanced-mode: fake-ip\n"),
    YamlSnippet("rule-providers", "rule-providers:\n  example:\n    type: http\n    behavior: domain\n    path: ./rules/example.yaml\n    url: https://example.com/rules.yaml\n    interval: 86400\n"),
    YamlSnippet("proxy-providers", "proxy-providers:\n  example:\n    type: http\n    path: ./providers/example.yaml\n    url: https://example.com/provider.yaml\n    interval: 86400\n"),
    YamlSnippet("mixed-port", "mixed-port: 7890\nallow-lan: false\nmode: rule\nlog-level: silent\n"),
)

private val yamlCompletions = listOf(
    YamlSnippet("name", "name: \n"),
    YamlSnippet("type", "type: \n"),
    YamlSnippet("server", "server: \n"),
    YamlSnippet("port", "port: \n"),
    YamlSnippet("cipher", "cipher: \n"),
    YamlSnippet("password", "password: \n"),
    YamlSnippet("udp", "udp: true\n"),
    YamlSnippet("url", "url: \n"),
    YamlSnippet("interval", "interval: 86400\n"),
    YamlSnippet("behavior", "behavior: domain\n"),
    YamlSnippet("path", "path: ./providers/example.yaml\n"),
    YamlSnippet("MATCH", "MATCH,DIRECT\n"),
    YamlSnippet("DOMAIN-SUFFIX", "DOMAIN-SUFFIX,example.com,Proxy\n"),
    YamlSnippet("GEOIP", "GEOIP,CN,DIRECT\n"),
)

private fun TextFieldValue.insertYamlSnippet(snippet: String): TextFieldValue {
    val start = minOf(selection.start, selection.end).coerceIn(0, text.length)
    val end = maxOf(selection.start, selection.end).coerceIn(0, text.length)
    val before = text.substring(0, start)
    val after = text.substring(end)
    val insertion = snippet.withInsertionSpacing(before, after)
    val updatedText = before + insertion + after
    val cursor = before.length + insertion.length
    return copy(text = updatedText, selection = TextRange(cursor))
}

private fun String.withInsertionSpacing(before: String, after: String): String {
    if (before.isBlank() && after.isBlank()) return this
    return buildString {
        if (before.isNotBlank() && !before.endsWith("\n")) {
            append('\n')
        }
        append(this@withInsertionSpacing)
        if (after.isNotBlank() && !endsWith("\n") && !after.startsWith("\n")) {
            append('\n')
        }
    }
}

private fun TextFieldValue.indentSelectedYamlLines(): TextFieldValue {
    return transformSelectedYamlLines { "  $it" }
}

private fun TextFieldValue.outdentSelectedYamlLines(): TextFieldValue {
    return transformSelectedYamlLines { line ->
        when {
            line.startsWith("  ") -> line.drop(2)
            line.startsWith("\t") -> line.drop(1)
            line.startsWith(" ") -> line.drop(1)
            else -> line
        }
    }
}

private fun TextFieldValue.toggleYamlComment(): TextFieldValue {
    return transformSelectedYamlLines { line ->
        val indentLength = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) line.length else it }
        val indent = line.take(indentLength)
        val body = line.drop(indentLength)
        if (body.startsWith("# ")) {
            indent + body.drop(2)
        } else if (body.startsWith("#")) {
            indent + body.drop(1)
        } else {
            "$indent# $body"
        }
    }
}

private fun TextFieldValue.cleanYamlWhitespace(): TextFieldValue {
    val updatedText = text
        .lines()
        .joinToString("\n") { line -> line.trimEnd() }
    return copy(
        text = updatedText,
        selection = TextRange(selection.start.coerceIn(0, updatedText.length), selection.end.coerceIn(0, updatedText.length)),
    )
}

private fun TextFieldValue.transformSelectedYamlLines(transform: (String) -> String): TextFieldValue {
    if (text.isEmpty()) return this

    val selectionStart = minOf(selection.start, selection.end).coerceIn(0, text.length)
    val selectionEnd = maxOf(selection.start, selection.end).coerceIn(0, text.length)
    val lineStart = text.lastIndexOf('\n', (selectionStart - 1).coerceAtLeast(0)).let { if (it < 0) 0 else it + 1 }
    val rawLineEnd = if (selectionEnd > selectionStart && selectionEnd <= text.length && text.getOrNull(selectionEnd - 1) == '\n') {
        selectionEnd - 1
    } else {
        selectionEnd
    }
    val lineEnd = text.indexOf('\n', rawLineEnd.coerceIn(0, text.length)).let { if (it < 0) text.length else it }
    val selectedBlock = text.substring(lineStart, lineEnd)
    val transformedBlock = selectedBlock
        .split('\n')
        .joinToString("\n") { line ->
            if (line.isBlank()) line else transform(line)
        }
    val updatedText = text.replaceRange(lineStart, lineEnd, transformedBlock)
    val selectionOffset = transformedBlock.length - selectedBlock.length
    val newSelection = if (selectionStart == selectionEnd) {
        TextRange((selectionStart + selectionOffset).coerceIn(0, updatedText.length))
    } else {
        TextRange(
            lineStart,
            (lineEnd + selectionOffset).coerceIn(0, updatedText.length),
        )
    }
    return copy(text = updatedText, selection = newSelection)
}

private fun String.yamlDiagnostics(): List<String> {
    if (isBlank()) return emptyList()
    val diagnostics = mutableListOf<String>()
    val topLevelKeys = mutableMapOf<String, Int>()
    var bracketDepth = 0
    var braceDepth = 0

    lineSequence().forEachIndexed { index, line ->
        val lineNumber = index + 1
        val trimmed = line.trim()
        if (trimmed.isBlank() || trimmed.startsWith("#")) return@forEachIndexed

        if (line.takeWhile { it.isWhitespace() }.contains('\t')) {
            diagnostics += "第 $lineNumber 行：缩进包含 Tab，YAML 建议只使用空格。"
        }

        val content = line.substringBefore("#").trimEnd()
        if (content.count { it == '"' } % 2 != 0) {
            diagnostics += "第 $lineNumber 行：双引号可能没有闭合。"
        }
        if (content.count { it == '\'' } % 2 != 0) {
            diagnostics += "第 $lineNumber 行：单引号可能没有闭合。"
        }

        bracketDepth += content.count { it == '[' } - content.count { it == ']' }
        braceDepth += content.count { it == '{' } - content.count { it == '}' }

        if (
            content.looksLikeYamlEntry() &&
            !content.contains(":") &&
            !content.startsWith("- ") &&
            !content.startsWith("!") &&
            !content.contains(",")
        ) {
            diagnostics += "第 $lineNumber 行：这一行看起来像配置项，但缺少冒号。"
        }

        topLevelKeyRegex.find(content)?.let { match ->
            val key = match.groupValues[1]
            val previousLine = topLevelKeys.putIfAbsent(key, lineNumber)
            if (previousLine != null) {
                diagnostics += "第 $lineNumber 行：顶层键 `$key` 与第 $previousLine 行重复。"
            }
        }
    }

    if (bracketDepth > 0) diagnostics += "方括号 `[` 可能没有闭合。"
    if (bracketDepth < 0) diagnostics += "方括号 `]` 数量多于 `[`。"
    if (braceDepth > 0) diagnostics += "花括号 `{` 可能没有闭合。"
    if (braceDepth < 0) diagnostics += "花括号 `}` 数量多于 `{`。"
    return diagnostics.distinct()
}

private fun String.looksLikeYamlEntry(): Boolean {
    if (isBlank()) return false
    val compact = trimStart()
    return compact.firstOrNull()?.isLetterOrDigit() == true || compact.startsWith("-")
}

private val topLevelKeyRegex = Regex("""^([A-Za-z0-9_-]+)\s*:""")

private const val LARGE_EDITOR_HIGHLIGHT_LIMIT = 160_000
private const val LARGE_EDITOR_LINE_LIMIT = 4_000

@Composable
private fun rememberYamlHighlightTransformation(
    searchMatches: List<IntRange>,
    activeSearchIndex: Int,
    enabled: Boolean,
): VisualTransformation {
    val colors = MaterialTheme.colorScheme
    return remember(
        enabled,
        colors.primary,
        colors.tertiary,
        colors.secondary,
        colors.error,
        colors.outline,
        colors.primaryContainer,
        colors.secondaryContainer,
        searchMatches,
        activeSearchIndex,
    ) {
        if (!enabled) return@remember VisualTransformation.None
        YamlHighlightTransformation(
            keyColor = colors.primary,
            scalarColor = colors.tertiary,
            literalColor = colors.secondary,
            warningColor = colors.error,
            commentColor = colors.outline,
            searchColor = colors.secondaryContainer,
            activeSearchColor = colors.primaryContainer,
            searchMatches = searchMatches,
            activeSearchIndex = activeSearchIndex,
        )
    }
}

private class YamlHighlightTransformation(
    private val keyColor: Color,
    private val scalarColor: Color,
    private val literalColor: Color,
    private val warningColor: Color,
    private val commentColor: Color,
    private val searchColor: Color,
    private val activeSearchColor: Color,
    private val searchMatches: List<IntRange>,
    private val activeSearchIndex: Int,
) : VisualTransformation {
    override fun filter(text: AnnotatedString): TransformedText {
        val raw = text.text
        val builder = AnnotatedString.Builder(raw)
        var lineStart = 0
        raw.lineSequence().forEach { line ->
            highlightLine(builder, line, lineStart)
            lineStart += line.length + 1
        }
        searchMatches.forEachIndexed { index, range ->
            if (range.first >= 0 && range.last <= raw.length && range.first < range.last) {
                builder.addStyle(
                    SpanStyle(background = if (index == activeSearchIndex) activeSearchColor else searchColor),
                    range.first,
                    range.last,
                )
            }
        }
        return TransformedText(builder.toAnnotatedString(), OffsetMapping.Identity)
    }

    private fun highlightLine(
        builder: AnnotatedString.Builder,
        line: String,
        lineStart: Int,
    ) {
        val commentIndex = line.indexOf('#')
        val contentEnd = if (commentIndex >= 0) commentIndex else line.length
        if (commentIndex >= 0) {
            builder.addStyle(
                SpanStyle(color = commentColor, fontWeight = FontWeight.Normal),
                lineStart + commentIndex,
                lineStart + line.length,
            )
        }

        keyRegex.find(line)?.let { match ->
            val keyGroup = match.groups[1] ?: return@let
            if (keyGroup.range.first < contentEnd) {
                builder.addStyle(
                    SpanStyle(color = keyColor, fontWeight = FontWeight.SemiBold),
                    lineStart + keyGroup.range.first,
                    lineStart + keyGroup.range.last + 1,
                )
            }
        }

        scalarRegex.findAll(line.substring(0, contentEnd)).forEach { match ->
            builder.addStyle(
                SpanStyle(color = scalarColor, fontWeight = FontWeight.Medium),
                lineStart + match.range.first,
                lineStart + match.range.last + 1,
            )
        }

        literalRegex.findAll(line.substring(0, contentEnd)).forEach { match ->
            builder.addStyle(
                SpanStyle(color = literalColor),
                lineStart + match.range.first,
                lineStart + match.range.last + 1,
            )
        }

        if (line.take(contentEnd).contains("!!")) {
            builder.addStyle(
                SpanStyle(color = warningColor, fontWeight = FontWeight.Bold),
                lineStart,
                lineStart + contentEnd,
            )
        }
    }

    companion object {
        private val keyRegex = Regex("""^\s*-?\s*([A-Za-z0-9_-]+)\s*:""")
        private val scalarRegex = Regex("""(?<![A-Za-z0-9_-])(true|false|null|rule|global|direct|select|url-test|fallback|load-balance|http|file|domain|ipcidr|classical)(?![A-Za-z0-9_-])""", RegexOption.IGNORE_CASE)
        private val literalRegex = Regex("""(?<![A-Za-z0-9_-])(\d+|DIRECT|REJECT|Proxy|MATCH|DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|GEOIP|IP-CIDR|PROCESS-NAME)(?![A-Za-z0-9_-])""")
    }
}

private fun String.searchMatches(query: String): List<IntRange> {
    val keyword = query.trim()
    if (keyword.isBlank()) return emptyList()
    val matches = mutableListOf<IntRange>()
    var startIndex = 0
    while (startIndex < length) {
        val index = indexOf(keyword, startIndex, ignoreCase = true)
        if (index < 0) break
        matches += index until index + keyword.length
        startIndex = index + keyword.length
    }
    return matches
}
