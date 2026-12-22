package com.admirepowered.pulse.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ListAlt
import androidx.compose.material.icons.automirrored.filled.ReceiptLong
import androidx.compose.material.icons.filled.Cable
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.EditNote
import androidx.compose.material.icons.filled.Inventory2
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Icon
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.admirepowered.pulse.ui.screens.AccessControlScreen
import com.admirepowered.pulse.ui.screens.ConnectionsScreen
import com.admirepowered.pulse.ui.screens.CustomRulesScreen
import com.admirepowered.pulse.ui.screens.DashboardScreen
import com.admirepowered.pulse.ui.screens.LogsScreen
import com.admirepowered.pulse.ui.screens.ProfileEditorScreen
import com.admirepowered.pulse.ui.screens.ProfilesScreen
import com.admirepowered.pulse.ui.screens.ProvidersScreen
import com.admirepowered.pulse.ui.screens.ProxiesScreen
import com.admirepowered.pulse.ui.screens.RulesScreen
import com.admirepowered.pulse.ui.screens.SettingsScreen
import com.admirepowered.pulse.ui.theme.PulseThemeTokens

val PULSE_FLOATING_DOCK_CLEARANCE = 96.dp

@Composable
fun PulseApp(
    state: PulseAppState,
    onScreenChange: (PulseScreen) -> Unit,
    onToggleVpn: (Boolean) -> Unit,
    onModeChange: (ProxyMode) -> Unit,
    onRefreshDashboard: () -> Unit,
    onThemeChange: (ThemeMode) -> Unit,
    onProfileSelect: (String) -> Unit,
    onProxySelect: (String) -> Unit,
    onTestProxyDelays: () -> Unit,
    onTestProxyGroupDelays: (String) -> Unit,
    onTestProxyDelay: (String) -> Unit,
    onRefreshProfile: (String) -> Unit,
    onRefreshAllProfiles: () -> Unit,
    onRefreshAllProfilesWithProxy: (Boolean) -> Unit,
    onRefreshProfileWithProxy: (String, Boolean) -> Unit,
    onUpdateProfileSource: (String, String) -> Unit,
    onRenameProfile: (String, String) -> Unit,
    onCopyProfileSource: (String) -> Unit,
    onShareProfileContent: (String) -> Unit,
    onExportProfileContent: (ProfileItem) -> Unit,
    onProfileEditorContentChange: (String) -> Unit,
    onSaveProfileEditor: () -> Unit,
    onShareProfileEditor: (String) -> Unit,
    onExportProfileEditorToFile: (String) -> Unit,
    onCloseProfileEditor: () -> Unit,
    onDeleteProfile: (String) -> Unit,
    onImportUrlChange: (String) -> Unit,
    onImportProfile: () -> Unit,
    onImportClipboardProfile: (String) -> Unit,
    onImportProfileFile: () -> Unit,
    onRefreshLogs: () -> Unit,
    onClearLogs: () -> Unit,
    onShareLogs: (String) -> Unit,
    onExportLogsToFile: (String) -> Unit,
    onRefreshRules: () -> Unit,
    onShareRules: (String) -> Unit,
    onExportRulesToFile: (String) -> Unit,
    onOpenCustomRules: () -> Unit,
    onCloseCustomRules: () -> Unit,
    onAddCustomRule: () -> Unit,
    onImportCustomRulesFromText: (String) -> Unit,
    onImportCustomRulesFromFile: () -> Unit,
    onExportCustomRulesToFile: (String) -> Unit,
    onUpdateCustomRule: (Int, CustomRuleItem) -> Unit,
    onDuplicateCustomRule: (Int) -> Unit,
    onMoveCustomRule: (Int, Int) -> Unit,
    onDeleteCustomRule: (Int) -> Unit,
    onSaveCustomRules: () -> Unit,
    onShareCustomRules: (String) -> Unit,
    onRefreshProviders: () -> Unit,
    onUpdateProvider: (String, ProviderKind) -> Unit,
    onUpdateAllProviders: () -> Unit,
    onUpdateProviders: (List<ProviderItem>) -> Unit,
    onRefreshConnections: () -> Unit,
    onCloseConnection: (String) -> Unit,
    onCloseAllConnections: () -> Unit,
    onClearClosedConnections: () -> Unit,
    onShareConnections: (String) -> Unit,
    onExportConnectionsToFile: (String) -> Unit,
    onRestartCore: () -> Unit,
    onAllowLanChange: (Boolean) -> Unit,
    onCoreLogLevelChange: (CoreLogLevel) -> Unit,
    onAccessControlModeChange: (AccessControlMode) -> Unit,
    onToggleAccessControlApp: (String) -> Unit,
    onSetAccessControlApps: (Set<String>, Boolean) -> Unit,
    onInvertAccessControlApps: (Set<String>) -> Unit,
    onShareAccessControl: (String) -> Unit,
    onExportAccessControlToFile: (String) -> Unit,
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
) {
    var returnTarget by rememberSaveable { mutableStateOf(PulseScreen.Settings) }
    if (
        state.screen == PulseScreen.Connections ||
        state.screen == PulseScreen.Rules ||
        state.screen == PulseScreen.Providers ||
        state.screen == PulseScreen.ProfileEditor ||
        state.screen == PulseScreen.CustomRules ||
        state.screen == PulseScreen.Logs ||
        state.screen == PulseScreen.AccessControl
    ) {
        BackHandler {
            if (state.screen == PulseScreen.ProfileEditor) {
                onCloseProfileEditor()
            } else if (state.screen == PulseScreen.CustomRules) {
                onCloseCustomRules()
            } else {
                onScreenChange(returnTarget)
            }
        }
    }
    val bottomScreens = remember {
        listOf(
            PulseScreen.Dashboard,
            PulseScreen.Proxies,
            PulseScreen.Profiles,
            PulseScreen.Settings,
        )
    }
    val showDock = state.screen in bottomScreens

    Box(modifier = Modifier.fillMaxSize()) {
        val screenModifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .navigationBarsPadding()

        when (state.screen) {
            PulseScreen.Dashboard -> DashboardScreen(
                state = state,
                onToggleVpn = onToggleVpn,
                onModeChange = onModeChange,
                onRestartCore = onRestartCore,
                onRefresh = onRefreshDashboard,
                onOpenProfiles = { onScreenChange(PulseScreen.Profiles) },
                onOpenProxies = { onScreenChange(PulseScreen.Proxies) },
                onOpenConnections = {
                    returnTarget = PulseScreen.Dashboard
                    onScreenChange(PulseScreen.Connections)
                },
                modifier = screenModifier,
            )

            PulseScreen.Profiles -> ProfilesScreen(
                profiles = state.profiles,
                selectedProfileId = state.selectedProfileId,
                refreshingProfileId = state.refreshingProfileId,
                importUrl = state.importUrl,
                importBusy = state.importBusy,
                message = state.profileMessage,
                onProfileSelect = onProfileSelect,
                onRefreshProfile = onRefreshProfile,
                onRefreshAllProfiles = onRefreshAllProfiles,
                onRefreshAllProfilesWithProxy = onRefreshAllProfilesWithProxy,
                onRefreshProfileWithProxy = onRefreshProfileWithProxy,
                onUpdateProfileSource = onUpdateProfileSource,
                onRenameProfile = onRenameProfile,
                onCopyProfileSource = onCopyProfileSource,
                onShareProfileContent = onShareProfileContent,
                onExportProfileContent = onExportProfileContent,
                onDeleteProfile = onDeleteProfile,
                onImportUrlChange = onImportUrlChange,
                onImportProfile = onImportProfile,
                onImportClipboardProfile = onImportClipboardProfile,
                onImportProfileFile = onImportProfileFile,
                modifier = screenModifier,
            )

            PulseScreen.Proxies -> ProxiesScreen(
                groups = state.proxyGroups,
                loading = state.loadingProxies,
                measuring = state.measuringProxies,
                measuringProxyId = state.measuringProxyId,
                measuringGroupName = state.measuringProxyGroupName,
                message = state.proxyMessage,
                onProxySelect = onProxySelect,
                onTestProxyDelays = onTestProxyDelays,
                onTestProxyGroupDelays = onTestProxyGroupDelays,
                onTestProxyDelay = onTestProxyDelay,
                modifier = screenModifier,
            )

            PulseScreen.Connections -> ConnectionsScreen(
                connections = state.connections,
                closedConnections = state.closedConnections,
                traffic = state.traffic,
                loading = state.loadingConnections,
                message = state.connectionMessage,
                onBack = { onScreenChange(returnTarget) },
                onRefresh = onRefreshConnections,
                onClose = onCloseConnection,
                onCloseAll = onCloseAllConnections,
                onClearClosed = onClearClosedConnections,
                onShare = onShareConnections,
                onExportFile = onExportConnectionsToFile,
                modifier = screenModifier,
            )

            PulseScreen.Rules -> RulesScreen(
                rules = state.rules,
                loading = state.loadingRules,
                message = state.ruleMessage,
                onBack = { onScreenChange(PulseScreen.Settings) },
                onRefresh = onRefreshRules,
                onOpenCustomRules = onOpenCustomRules,
                onShare = onShareRules,
                onExportFile = onExportRulesToFile,
                modifier = screenModifier,
            )

            PulseScreen.CustomRules -> CustomRulesScreen(
                rules = state.customRules,
                policies = state.customRulePolicies,
                loading = state.loadingCustomRules,
                saving = state.savingCustomRules,
                message = state.customRuleMessage,
                onBack = onCloseCustomRules,
                onAdd = onAddCustomRule,
                onImportText = onImportCustomRulesFromText,
                onImportFile = onImportCustomRulesFromFile,
                onExportFile = onExportCustomRulesToFile,
                onUpdate = onUpdateCustomRule,
                onDuplicate = onDuplicateCustomRule,
                onMove = onMoveCustomRule,
                onDelete = onDeleteCustomRule,
                onSave = onSaveCustomRules,
                onShare = onShareCustomRules,
                modifier = screenModifier,
            )

            PulseScreen.Providers -> ProvidersScreen(
                providers = state.providers,
                loading = state.loadingProviders,
                updatingProviderName = state.updatingProviderName,
                message = state.providerMessage,
                onBack = { onScreenChange(PulseScreen.Settings) },
                onRefresh = onRefreshProviders,
                onUpdateProvider = onUpdateProvider,
                onUpdateAllProviders = onUpdateAllProviders,
                onUpdateProviders = onUpdateProviders,
                modifier = screenModifier,
            )

            PulseScreen.ProfileEditor -> ProfileEditorScreen(
                title = state.editingProfileName,
                content = state.editingProfileContent,
                loading = state.loadingProfileContent,
                saving = state.savingProfileContent,
                message = state.profileEditorMessage,
                onContentChange = onProfileEditorContentChange,
                onSave = onSaveProfileEditor,
                onShare = onShareProfileEditor,
                onExportFile = onExportProfileEditorToFile,
                onBack = onCloseProfileEditor,
                modifier = screenModifier,
            )

            PulseScreen.Logs -> LogsScreen(
                logs = state.logs,
                message = state.logMessage,
                onRefresh = onRefreshLogs,
                onClear = onClearLogs,
                onShare = onShareLogs,
                onExportFile = onExportLogsToFile,
                onBack = { onScreenChange(PulseScreen.Settings) },
                modifier = screenModifier,
            )

            PulseScreen.AccessControl -> AccessControlScreen(
                mode = state.accessControlMode,
                apps = state.accessControlApps,
                onModeChange = onAccessControlModeChange,
                onToggleApp = onToggleAccessControlApp,
                onSelectApps = onSetAccessControlApps,
                onInvertSelection = onInvertAccessControlApps,
                onShare = onShareAccessControl,
                onExportFile = onExportAccessControlToFile,
                onBack = { onScreenChange(PulseScreen.Settings) },
                modifier = screenModifier,
            )

            PulseScreen.Settings -> SettingsScreen(
                state = state,
                onThemeChange = onThemeChange,
                onAllowLanChange = onAllowLanChange,
                onCoreLogLevelChange = onCoreLogLevelChange,
                onAutoStartVpnChange = onAutoStartVpnChange,
                onAutoUpdateProfilesChange = onAutoUpdateProfilesChange,
                onProxyUpdateProfilesChange = onProxyUpdateProfilesChange,
                onDelayTestUrlChange = onDelayTestUrlChange,
                onUpdateExternalResources = onUpdateExternalResources,
                onCheckForUpdates = onCheckForUpdates,
                onDownloadAndInstallUpdate = onDownloadAndInstallUpdate,
                onOpenUpdateRelease = onOpenUpdateRelease,
                onDisableUpdateCheckChange = onDisableUpdateCheckChange,
                onWebDavEnabledChange = onWebDavEnabledChange,
                onWebDavUrlChange = onWebDavUrlChange,
                onWebDavUsernameChange = onWebDavUsernameChange,
                onWebDavPasswordChange = onWebDavPasswordChange,
                onUploadWebDavProfiles = onUploadWebDavProfiles,
                onDownloadWebDavProfiles = onDownloadWebDavProfiles,
                onExportLocalBackup = onExportLocalBackup,
                onImportLocalBackup = onImportLocalBackup,
                onChooseBackground = onChooseBackground,
                onClearBackground = onClearBackground,
                onSelectBackground = onSelectBackground,
                onDeleteBackground = onDeleteBackground,
                onBackgroundOpacityChange = onBackgroundOpacityChange,
                onBackgroundBlurChange = onBackgroundBlurChange,
                onRestartCore = onRestartCore,
                onOpenConnections = {
                    returnTarget = PulseScreen.Settings
                    onScreenChange(PulseScreen.Connections)
                },
                onOpenRules = {
                    returnTarget = PulseScreen.Settings
                    onScreenChange(PulseScreen.Rules)
                },
                onOpenProviders = {
                    returnTarget = PulseScreen.Settings
                    onScreenChange(PulseScreen.Providers)
                },
                onOpenLogs = {
                    returnTarget = PulseScreen.Settings
                    onScreenChange(PulseScreen.Logs)
                },
                onOpenAccessControl = {
                    returnTarget = PulseScreen.Settings
                    onScreenChange(PulseScreen.AccessControl)
                },
                modifier = screenModifier,
            )
        }

        // FlClash-inspired floating capsule Navigation Dock with sliding active pill lens
        AnimatedVisibility(
            visible = showDock,
            enter = fadeIn(tween(180)) + slideInVertically(tween(220)) { it / 2 },
            exit = fadeOut(tween(140)) + slideOutVertically(tween(180)) { it / 2 },
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 12.dp),
        ) {
            PulseFloatingDock(
                screens = bottomScreens,
                currentScreen = state.screen,
                onSelect = onScreenChange,
            )
        }
    }
}

/**
 * FlClash-inspired floating pill Navigation Dock with animated spring sliding lens.
 */
@Composable
private fun PulseFloatingDock(
    screens: List<PulseScreen>,
    currentScreen: PulseScreen,
    onSelect: (PulseScreen) -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = PulseThemeTokens.colors
    val selectedIndex = screens.indexOfFirst { it.isSelectedFor(currentScreen) }.coerceAtLeast(0)
    val dockShape = RoundedCornerShape(30.dp)
    val dockSurfaceColor = if (PulseThemeTokens.hasCustomBackground) {
        palette.navBarSurface.copy(alpha = 0.88f)
    } else {
        palette.navBarSurface.copy(alpha = 0.96f)
    }

    Surface(
        modifier = modifier
            .widthIn(max = 420.dp)
            .fillMaxWidth()
            .height(64.dp),
        shape = dockShape,
        color = dockSurfaceColor,
        border = BorderStroke(1.dp, palette.cardBorder),
        shadowElevation = 10.dp,
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxSize()
                .padding(5.dp),
        ) {
            val slotWidth = maxWidth / screens.size.coerceAtLeast(1)
            val lensOffset by animateDpAsState(
                targetValue = slotWidth * selectedIndex,
                animationSpec = spring(
                    dampingRatio = Spring.DampingRatioNoBouncy,
                    stiffness = Spring.StiffnessMediumLow,
                ),
                label = "dockLensOffset",
            )

            // Sliding active pill lens
            Box(
                modifier = Modifier
                    .offset(x = lensOffset)
                    .width(slotWidth)
                    .fillMaxHeight()
                    .clip(RoundedCornerShape(25.dp))
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)),
            )

            Row(
                modifier = Modifier.fillMaxSize(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                screens.forEach { screen ->
                    val selected = screen.isSelectedFor(currentScreen)
                    val tint by animateColorAsState(
                        targetValue = if (selected) MaterialTheme.colorScheme.primary else palette.mutedText,
                        animationSpec = tween(160),
                        label = "dockTint",
                    )
                    val interactionSource = remember { MutableInteractionSource() }
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(25.dp))
                            .clickable(
                                interactionSource = interactionSource,
                                indication = null,
                                onClick = { onSelect(screen) },
                            ),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(2.dp, Alignment.CenterVertically),
                    ) {
                        Icon(
                            imageVector = screen.navIcon(selected),
                            contentDescription = screen.label,
                            tint = tint,
                            modifier = Modifier.size(22.dp),
                        )
                        Text(
                            text = screen.label,
                            style = MaterialTheme.typography.labelSmall.copy(
                                fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            ),
                            color = tint,
                            maxLines = 1,
                        )
                    }
                }
            }
        }
    }
}

private fun PulseScreen.isSelectedFor(current: PulseScreen): Boolean {
    if (this == current) return true
    if (this == PulseScreen.Profiles && current == PulseScreen.ProfileEditor) return true
    return this == PulseScreen.Settings && (
        current == PulseScreen.Connections ||
            current == PulseScreen.Rules ||
            current == PulseScreen.CustomRules ||
            current == PulseScreen.Providers ||
            current == PulseScreen.Logs ||
            current == PulseScreen.AccessControl
    )
}

private fun PulseScreen.navIcon(selected: Boolean): ImageVector = when (this) {
    PulseScreen.Dashboard -> if (selected) Icons.Filled.Dashboard else Icons.Outlined.Dashboard
    PulseScreen.Profiles -> if (selected) Icons.Filled.Storage else Icons.Outlined.Storage
    PulseScreen.Proxies -> if (selected) Icons.Filled.Dns else Icons.Outlined.Dns
    PulseScreen.Settings -> if (selected) Icons.Filled.Settings else Icons.Outlined.Settings
    PulseScreen.Connections -> Icons.Filled.Cable
    PulseScreen.Rules -> Icons.AutoMirrored.Filled.ListAlt
    PulseScreen.Providers -> Icons.Filled.Inventory2
    PulseScreen.ProfileEditor -> Icons.Filled.EditNote
    PulseScreen.CustomRules -> Icons.AutoMirrored.Filled.ListAlt
    PulseScreen.Logs -> Icons.AutoMirrored.Filled.ReceiptLong
    PulseScreen.AccessControl -> Icons.Filled.Settings
}
