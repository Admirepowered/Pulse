package com.admirepowered.pulse.ui.screens

import android.widget.Toast
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudQueue
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Route
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.WifiOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
import com.admirepowered.pulse.ui.ProfileItem
import com.admirepowered.pulse.ui.SubscriptionInfoItem
import com.admirepowered.pulse.ui.components.PulseTonalIcon
import com.admirepowered.pulse.ui.components.SelectionBadge
import com.admirepowered.pulse.ui.components.adaptiveCardColor
import com.admirepowered.pulse.ui.theme.PulseThemeTokens

@OptIn(ExperimentalFoundationApi::class, ExperimentalMaterial3Api::class)
@Composable
fun ProfilesScreen(
    profiles: List<ProfileItem>,
    selectedProfileId: String,
    refreshingProfileId: String?,
    importUrl: String,
    importBusy: Boolean,
    message: String,
    onProfileSelect: (String) -> Unit,
    onRefreshProfile: (String) -> Unit,
    onRefreshAllProfiles: () -> Unit,
    onRefreshAllProfilesWithProxy: (Boolean) -> Unit,
    onRefreshProfileWithProxy: (String, Boolean) -> Unit,
    onUpdateProfileSource: (String, String) -> Unit,
    onRenameProfile: (String, String) -> Unit,
    onCopyProfileSource: (String) -> Unit,
    onShareProfileContent: (String) -> Unit,
    onExportProfileContent: (ProfileItem) -> Unit,
    onDeleteProfile: (String) -> Unit,
    onImportUrlChange: (String) -> Unit,
    onImportProfile: () -> Unit,
    onImportClipboardProfile: (String) -> Unit,
    onImportProfileFile: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val palette = PulseThemeTokens.colors

    var editingProfile by remember { mutableStateOf<ProfileItem?>(null) }
    var editingUrl by remember { mutableStateOf("") }
    var renamingProfile by remember { mutableStateOf<ProfileItem?>(null) }
    var editingName by remember { mutableStateOf("") }
    var deletingProfile by remember { mutableStateOf<ProfileItem?>(null) }
    var updateAllMenuExpanded by remember { mutableStateOf(false) }
    var showAddSheet by rememberSaveable { mutableStateOf(false) }
    var searchOpen by rememberSaveable { mutableStateOf(false) }
    var query by rememberSaveable { mutableStateOf("") }

    val filteredProfiles = remember(profiles, query) {
        val keyword = query.trim().lowercase()
        profiles.filter { profile ->
            keyword.isBlank() || profile.searchText().lowercase().contains(keyword)
        }
    }

    deletingProfile?.let { profile ->
        AlertDialog(
            onDismissRequest = { deletingProfile = null },
            title = { Text("删除订阅") },
            text = { Text("确定删除「${profile.name}」吗？配置文件会从 Pulse 数据目录移除。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        onDeleteProfile(profile.id)
                        deletingProfile = null
                    },
                ) {
                    Text("删除", color = palette.danger)
                }
            },
            dismissButton = {
                TextButton(onClick = { deletingProfile = null }) {
                    Text("取消")
                }
            },
        )
    }

    renamingProfile?.let { profile ->
        AlertDialog(
            onDismissRequest = {
                renamingProfile = null
                editingName = ""
            },
            title = { Text("重命名订阅") },
            text = {
                OutlinedTextField(
                    value = editingName,
                    onValueChange = { editingName = it },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    label = { Text("订阅名称") },
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(
                    enabled = editingName.isNotBlank(),
                    onClick = {
                        val nextName = editingName.trim()
                        if (nextName.isNotBlank() && nextName != profile.name) {
                            onRenameProfile(profile.id, nextName)
                        }
                        renamingProfile = null
                        editingName = ""
                    },
                ) {
                    Text("保存")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        renamingProfile = null
                        editingName = ""
                    },
                ) {
                    Text("取消")
                }
            },
        )
    }

    editingProfile?.let { profile ->
        AlertDialog(
            onDismissRequest = {
                editingProfile = null
                editingUrl = ""
            },
            title = { Text("编辑订阅 URL") },
            text = {
                OutlinedTextField(
                    value = editingUrl,
                    onValueChange = { editingUrl = it },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    label = { Text("订阅 URL") },
                    placeholder = { Text("https://example.com/config.yaml") },
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(
                    enabled = editingUrl.isNotBlank(),
                    onClick = {
                        val nextUrl = editingUrl.trim()
                        if (nextUrl.isNotBlank() && nextUrl != profile.url) {
                            onUpdateProfileSource(profile.id, nextUrl)
                        }
                        editingProfile = null
                        editingUrl = ""
                    },
                ) {
                    Text("保存")
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        editingProfile = null
                        editingUrl = ""
                    },
                ) {
                    Text("取消")
                }
            },
        )
    }

    if (showAddSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showAddSheet = false },
            sheetState = sheetState,
            containerColor = palette.cardSurface,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Text("添加订阅", style = MaterialTheme.typography.titleLarge)
                OutlinedTextField(
                    value = importUrl,
                    onValueChange = onImportUrlChange,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    shape = RoundedCornerShape(16.dp),
                    label = { Text("订阅 URL") },
                    placeholder = { Text("https://example.com/config.yaml") },
                    leadingIcon = { Icon(Icons.Rounded.Link, contentDescription = null) },
                    trailingIcon = {
                        if (importUrl.isNotBlank()) {
                            IconButton(onClick = { onImportUrlChange("") }) {
                                Icon(Icons.Rounded.Close, contentDescription = "清空")
                            }
                        } else {
                            IconButton(
                                onClick = {
                                    clipboard.getText()?.text?.trim()?.takeIf { it.isNotBlank() }?.let(onImportUrlChange)
                                },
                            ) {
                                Icon(Icons.Rounded.ContentPaste, contentDescription = "粘贴")
                            }
                        }
                    },
                )
                Button(
                    onClick = {
                        onImportProfile()
                        showAddSheet = false
                    },
                    enabled = importUrl.isNotBlank() && !importBusy,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                ) {
                    if (importBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimary,
                        )
                    } else {
                        Text("通过 URL 导入", style = MaterialTheme.typography.labelLarge)
                    }
                }
                HorizontalDivider(color = palette.subtleDivider)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    SheetImportOption(
                        icon = Icons.Rounded.ContentPaste,
                        title = "剪贴板导入",
                        subtitle = "直接解析链接或配置",
                        enabled = !importBusy,
                        onClick = {
                            val clipText = clipboard.getText()?.text
                            if (clipText.isNullOrBlank()) {
                                Toast.makeText(context, "剪贴板为空", Toast.LENGTH_SHORT).show()
                            } else {
                                onImportClipboardProfile(clipText)
                                showAddSheet = false
                            }
                        },
                        modifier = Modifier.weight(1f),
                    )
                    SheetImportOption(
                        icon = Icons.Rounded.FolderOpen,
                        title = "本地文件",
                        subtitle = "选择 YAML 配置",
                        enabled = !importBusy,
                        onClick = {
                            showAddSheet = false
                            onImportProfileFile()
                        },
                        modifier = Modifier.weight(1f),
                    )
                }
            }
        }
    }

    Box(modifier = modifier.fillMaxSize()) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 164.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        modifier = Modifier.weight(1f),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("订阅", style = MaterialTheme.typography.headlineMedium)
                        Surface(
                            shape = CircleShape,
                            color = palette.tonalBlock,
                        ) {
                            Text(
                                text = "${profiles.size}",
                                style = MaterialTheme.typography.labelMedium.copy(fontFeatureSettings = "tnum"),
                                color = palette.mutedText,
                                modifier = Modifier.padding(horizontal = 9.dp, vertical = 3.dp),
                            )
                        }
                    }
                    if (importBusy) {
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
                            contentDescription = "搜索订阅",
                        )
                    }
                    IconButton(
                        onClick = onRefreshAllProfiles,
                        enabled = profiles.any { it.url.isNotBlank() } && refreshingProfileId == null && !importBusy,
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = "更新全部订阅")
                    }
                    Box {
                        IconButton(
                            onClick = { updateAllMenuExpanded = true },
                            enabled = profiles.any { it.url.isNotBlank() } && refreshingProfileId == null && !importBusy,
                        ) {
                            Icon(Icons.Rounded.MoreVert, contentDescription = "更多操作")
                        }
                        DropdownMenu(
                            expanded = updateAllMenuExpanded,
                            onDismissRequest = { updateAllMenuExpanded = false },
                        ) {
                            DropdownMenuItem(
                                text = { Text("按设置更新全部") },
                                leadingIcon = { Icon(Icons.Rounded.Refresh, contentDescription = null) },
                                onClick = {
                                    updateAllMenuExpanded = false
                                    onRefreshAllProfiles()
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("全部通过代理更新") },
                                leadingIcon = { Icon(Icons.Rounded.Route, contentDescription = null) },
                                onClick = {
                                    updateAllMenuExpanded = false
                                    onRefreshAllProfilesWithProxy(true)
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("全部直连更新") },
                                leadingIcon = { Icon(Icons.Rounded.WifiOff, contentDescription = null) },
                                onClick = {
                                    updateAllMenuExpanded = false
                                    onRefreshAllProfilesWithProxy(false)
                                },
                            )
                        }
                    }
                }
            }

            if (searchOpen || query.isNotBlank()) {
                item {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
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
                            if (query.isNotBlank()) {
                                IconButton(onClick = { query = "" }) {
                                    Icon(Icons.Rounded.Close, contentDescription = "清空搜索", modifier = Modifier.size(18.dp))
                                }
                            }
                        },
                        placeholder = { Text("搜索订阅名称、URL、流量或到期时间") },
                    )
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

            if (filteredProfiles.isEmpty()) {
                item {
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = adaptiveCardColor(),
                        border = BorderStroke(1.dp, palette.cardBorder),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 36.dp, horizontal = 20.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Text(
                                text = if (profiles.isEmpty()) "暂无订阅配置" else "没有匹配的订阅",
                                style = MaterialTheme.typography.titleMedium,
                                color = palette.mutedText,
                            )
                            if (profiles.isEmpty()) {
                                Button(
                                    onClick = { showAddSheet = true },
                                    shape = RoundedCornerShape(14.dp),
                                ) {
                                    Icon(Icons.Rounded.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                                    Text("添加订阅", modifier = Modifier.padding(start = 6.dp))
                                }
                            }
                        }
                    }
                }
            }

            items(filteredProfiles, key = { it.id }) { profile ->
                val selected = profile.id == selectedProfileId
                val isRefreshing = refreshingProfileId == profile.id
                var actionMenuExpanded by remember(profile.id) { mutableStateOf(false) }

                val cardBg = if (selected) {
                    MaterialTheme.colorScheme.primary.copy(alpha = 0.09f)
                } else {
                    adaptiveCardColor()
                }
                val borderColor = if (selected) {
                    MaterialTheme.colorScheme.primary.copy(alpha = 0.6f)
                } else {
                    palette.cardBorder
                }

                Surface(
                    shape = RoundedCornerShape(22.dp),
                    color = cardBg,
                    border = BorderStroke(if (selected) 1.5.dp else 1.dp, borderColor),
                    shadowElevation = if (PulseThemeTokens.hasCustomBackground || selected) 0.dp else 1.dp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(22.dp))
                        .combinedClickable(
                            onClick = { onProfileSelect(profile.id) },
                            onLongClick = { actionMenuExpanded = true },
                        ),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            PulseTonalIcon(
                                icon = if (profile.url.isNotBlank()) Icons.Rounded.CloudQueue else Icons.Rounded.Description,
                                tint = if (selected) MaterialTheme.colorScheme.primary else palette.mutedText,
                                containerColor = if (selected) {
                                    MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                                } else {
                                    palette.tonalBlock
                                },
                            )
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(3.dp),
                            ) {
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = profile.name,
                                        style = MaterialTheme.typography.titleMedium.copy(
                                            fontWeight = FontWeight.SemiBold,
                                        ),
                                        color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f, fill = false),
                                    )
                                    if (profile.subscription.expire.isNotBlank()) {
                                        Surface(
                                            shape = RoundedCornerShape(6.dp),
                                            color = palette.tonalBlock,
                                        ) {
                                            Text(
                                                text = profile.subscription.expire,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = palette.mutedText,
                                                maxLines = 1,
                                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                                            )
                                        }
                                    }
                                }
                                Text(
                                    text = profileMeta(profile),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = palette.mutedText,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            if (isRefreshing) {
                                CircularProgressIndicator(
                                    modifier = Modifier
                                        .padding(horizontal = 8.dp)
                                        .size(20.dp),
                                    strokeWidth = 2.dp,
                                )
                            } else if (profile.url.isNotBlank()) {
                                IconButton(
                                    onClick = { onRefreshProfile(profile.id) },
                                    modifier = Modifier.size(36.dp),
                                ) {
                                    Icon(
                                        Icons.Rounded.Refresh,
                                        contentDescription = "更新订阅",
                                        modifier = Modifier.size(20.dp),
                                    )
                                }
                            }
                            Box {
                                ProfileActionsMenu(
                                    profile = profile,
                                    canEdit = profile.id != "default" && profile.url.isNotBlank(),
                                    canDelete = profile.id != "default",
                                    onEdit = {
                                        editingProfile = profile
                                        editingUrl = profile.url
                                    },
                                    onRename = {
                                        renamingProfile = profile
                                        editingName = profile.name
                                    },
                                    onCopySource = { onCopyProfileSource(profile.id) },
                                    onShareProfileContent = { onShareProfileContent(profile.id) },
                                    onExportProfileContent = { onExportProfileContent(profile) },
                                    onRefreshWithProxy = { onRefreshProfileWithProxy(profile.id, true) },
                                    onRefreshDirect = { onRefreshProfileWithProxy(profile.id, false) },
                                    onDelete = { deletingProfile = profile },
                                    expandedOverride = actionMenuExpanded,
                                    onExpandedChange = { actionMenuExpanded = it },
                                )
                            }
                            AnimatedVisibility(visible = selected) {
                                SelectionBadge(size = 22.dp)
                            }
                        }
                        SubscriptionUsageBar(profile.subscription)
                    }
                }
            }
        }

        // FlClash-inspired floating '+' FAB
        FloatingActionButton(
            onClick = { showAddSheet = true },
            shape = RoundedCornerShape(18.dp),
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 18.dp, bottom = 92.dp),
        ) {
            Icon(
                imageVector = Icons.Rounded.Add,
                contentDescription = "添加订阅",
                modifier = Modifier.size(26.dp),
            )
        }
    }
}

@Composable
private fun SheetImportOption(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = PulseThemeTokens.colors
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .background(palette.tonalBlock)
            .clickable(enabled = enabled, onClick = onClick)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.size(22.dp),
        )
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.SemiBold),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = subtitle,
            style = MaterialTheme.typography.labelSmall,
            color = palette.mutedText,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

@Composable
private fun ProfileActionsMenu(
    profile: ProfileItem,
    canEdit: Boolean,
    canDelete: Boolean,
    onEdit: () -> Unit,
    onRename: () -> Unit,
    onCopySource: () -> Unit,
    onShareProfileContent: () -> Unit,
    onExportProfileContent: () -> Unit,
    onRefreshWithProxy: () -> Unit,
    onRefreshDirect: () -> Unit,
    onDelete: () -> Unit,
    expandedOverride: Boolean? = null,
    onExpandedChange: ((Boolean) -> Unit)? = null,
) {
    var internalExpanded by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    val expanded = expandedOverride ?: internalExpanded
    fun setExpanded(value: Boolean) {
        if (onExpandedChange != null) {
            onExpandedChange(value)
        } else {
            internalExpanded = value
        }
    }
    IconButton(
        onClick = { setExpanded(true) },
        modifier = Modifier.size(36.dp),
    ) {
        Icon(Icons.Rounded.MoreVert, contentDescription = "订阅操作", modifier = Modifier.size(20.dp))
    }
    DropdownMenu(
        expanded = expanded,
        onDismissRequest = { setExpanded(false) },
    ) {
        DropdownMenuItem(
            text = { Text("重命名") },
            leadingIcon = { Icon(Icons.Rounded.Edit, contentDescription = null) },
            onClick = {
                setExpanded(false)
                onRename()
            },
        )
        DropdownMenuItem(
            text = { Text("编辑 URL") },
            leadingIcon = { Icon(Icons.Rounded.Link, contentDescription = null) },
            enabled = canEdit,
            onClick = {
                setExpanded(false)
                onEdit()
            },
        )
        DropdownMenuItem(
            text = { Text("复制 URL") },
            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
            enabled = profile.url.isNotBlank(),
            onClick = {
                setExpanded(false)
                onCopySource()
            },
        )
        DropdownMenuItem(
            text = { Text("复制订阅信息") },
            leadingIcon = { Icon(Icons.Rounded.ContentCopy, contentDescription = null) },
            onClick = {
                setExpanded(false)
                clipboard.setText(AnnotatedString(profile.toSubscriptionInfoText()))
                Toast.makeText(context, "订阅信息已复制", Toast.LENGTH_SHORT).show()
            },
        )
        HorizontalDivider()
        DropdownMenuItem(
            text = { Text("通过代理更新") },
            leadingIcon = { Icon(Icons.Rounded.Route, contentDescription = null) },
            enabled = profile.url.isNotBlank(),
            onClick = {
                setExpanded(false)
                onRefreshWithProxy()
            },
        )
        DropdownMenuItem(
            text = { Text("直连更新") },
            leadingIcon = { Icon(Icons.Rounded.WifiOff, contentDescription = null) },
            enabled = profile.url.isNotBlank(),
            onClick = {
                setExpanded(false)
                onRefreshDirect()
            },
        )
        DropdownMenuItem(
            text = { Text("分享配置") },
            leadingIcon = { Icon(Icons.Rounded.Share, contentDescription = null) },
            onClick = {
                setExpanded(false)
                onShareProfileContent()
            },
        )
        DropdownMenuItem(
            text = { Text("导出配置") },
            leadingIcon = { Icon(Icons.Rounded.Download, contentDescription = null) },
            onClick = {
                setExpanded(false)
                onExportProfileContent()
            },
        )
        HorizontalDivider()
        DropdownMenuItem(
            text = { Text("删除", color = if (canDelete) PulseThemeTokens.colors.danger else PulseThemeTokens.colors.mutedText) },
            leadingIcon = {
                Icon(
                    Icons.Rounded.DeleteOutline,
                    contentDescription = null,
                    tint = if (canDelete) PulseThemeTokens.colors.danger else PulseThemeTokens.colors.mutedText,
                )
            },
            enabled = canDelete,
            onClick = {
                setExpanded(false)
                onDelete()
            },
        )
    }
}

@Composable
private fun SubscriptionUsageBar(subscription: SubscriptionInfoItem) {
    if (!subscription.hasData) return
    val palette = PulseThemeTokens.colors
    val progress = (subscription.percent / 100f).coerceIn(0f, 1f)
    val barColor = when {
        progress >= 0.92f -> palette.danger
        progress >= 0.78f -> palette.warning
        else -> MaterialTheme.colorScheme.primary
    }

    Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
        if (subscription.total.isNotBlank()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(7.dp)
                    .clip(CircleShape)
                    .background(palette.tonalBlock),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth(progress.coerceAtLeast(0.02f))
                        .height(7.dp)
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
                    style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = "剩余 ${subscription.available.ifBlank { "-" }}",
                    style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                    color = palette.mutedText,
                )
            }
        }
        if (subscription.updateInterval.isNotBlank()) {
            Text(
                text = "自动更新间隔 ${subscription.updateInterval}",
                style = MaterialTheme.typography.labelSmall,
                color = palette.mutedText,
            )
        }
    }
}

private fun profileMeta(profile: ProfileItem): String {
    val type = if (profile.url.isBlank()) "本地配置" else "远程订阅"
    return "$type · ${profile.updatedAt}"
}

private fun ProfileItem.toSubscriptionInfoText(): String {
    val info = subscription
    return buildString {
        appendLine(name)
        appendLine(profileMeta(this@toSubscriptionInfoText))
        if (url.isNotBlank()) appendLine("URL: $url")
        if (!info.hasData) {
            appendLine("订阅信息: 未提供")
        } else {
            appendLine("已用: ${info.used.ifBlank { "-" }}")
            appendLine("可用: ${info.available.ifBlank { "-" }}")
            appendLine("总量: ${info.total.ifBlank { "-" }}")
            appendLine("使用率: ${"%.1f".format(info.percent)}%")
            appendLine("到期: ${info.expire.ifBlank { "-" }}")
            if (info.updateInterval.isNotBlank()) {
                appendLine("更新间隔: ${info.updateInterval}")
            }
        }
    }.trimEnd()
}

private fun ProfileItem.searchText(): String {
    val subscription = subscription
    return listOf(
        name,
        url,
        profileMeta(this),
        subscription.used,
        subscription.available,
        subscription.total,
        subscription.expire,
        subscription.updateInterval,
    ).joinToString(" ")
}
