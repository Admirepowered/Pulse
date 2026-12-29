import {type CSSProperties, useCallback, useEffect, useMemo, useRef, useState} from 'react';
import {
    Activity,
    Bug,
    Cat,
    CircleStop,
    Cloud,
    Download,
    Gauge,
    ListChecks,
    Maximize2,
    Minus,
    Network,
    Play,
    RefreshCcw,
    Save,
    Settings as SettingsIcon,
    Shield,
    X,
} from 'lucide-react';
import './App.css';
import {
    AddProfileFromURL,
    AddProxyNode,
    AddRelayGroup,
    ApplyUpdate,
    CheckForUpdates,
    CloseAllConnections,
    CloseConnection,
    CloseWindow,
    DeleteProfile,
    DeleteBackgroundImage,
    EventsOn,
    ExitKeepServiceRunning,
    FetchConnections,
    FetchProviders,
    FetchProxyGroups,
    FetchRules,
    GetCustomNodeGroupMembers,
    GetLogs,
    GetSnapshot,
    GetProfileProxyGroups,
    GetProfileProxyNames,
    ImportProfileFromFile,
    ListBackgroundImages,
    ListNetworkInterfaces,
    MinimizeWindow,
    Models,
    OnFileDrop,
    OnFileDropOff,
    OpenDataDirectory,
    OpenURL,
    ReadBackgroundImageDataURL,
    ReadProfileContent,
    RemoveProxyFromGroup,
    RemoveProxyNode,
    ReadProfileCustomRules,
    ReadProfileRulePolicies,
    RenameProfile,
    RelaunchAsAdministrator,
    RestartCore,
    SaveProfileContent,
    SaveProfileCustomRules,
    SaveSettings,
    SelectBackgroundImage,
    SelectProxy,
    SetActiveProfile,
    SetGroupCustomProxies,
    SetProxyTargetGroups,
    StartCore,
    StopCore,
    TestProxyGroup,
    TestProxyNode,
    UpdateProfile,
    UpdateProfileSource,
    UpdateProfileWithProxy,
    UpdateProvider,
    UpdateStartupService,
    WindowToggleMaximise,
} from './api';
import {formatBytes, noticeError, StatusPill} from './components/common';
import {ConnectionsPage} from './pages/ConnectionsPage';
import {CustomRulesEditor} from './components/CustomRulesEditor';
import {YamlEditor} from './components/YamlEditor';
import {DashboardPage} from './pages/DashboardPage';
import {LogsPage} from './pages/LogsPage';
import {NodeEditorModal} from './pages/NodeEditorModal';
import {ProfilesPage} from './pages/ProfilesPage';
import {ProxiesPage} from './pages/ProxiesPage';
import {RelayChainModal} from './pages/RelayChainModal';
import {RulesPage} from './pages/RulesPage';
import {SettingsPage} from './pages/SettingsPage';
import {getTranslator} from './i18n';
import {
    emptySettings,
    emptySnapshot,
    emptyConnectionSnapshot,
    normalizeSettings,
    normalizeSnapshot,
    type ConnectionSnapshot,
    type CustomRule,
    type BackgroundImage,
    type ConnectionRow,
    type LogLine,
    type NetworkInterface,
    type Profile,
    type ProviderRow,
    type ProxyGroup,
    type ProxyNodeConfig,
    type RelayChainConfig,
    type RuleRow,
    type RuntimeState,
    type Settings,
    type TabId,
    type UpdateInfo,
} from './types';
import {TunPage} from './pages/TunPage';

const tabs: { id: TabId; labelKey?: Parameters<ReturnType<typeof getTranslator>>[0]; label?: string; icon: typeof Gauge }[] = [
    {id: 'dashboard', labelKey: 'dashboard', icon: Gauge},
    {id: 'proxies', labelKey: 'proxies', icon: Network},
    {id: 'profiles', labelKey: 'profiles', icon: Cloud},
    {id: 'rules', labelKey: 'rules', icon: ListChecks},
    {id: 'connections', labelKey: 'connections', icon: Activity},
    {id: 'logs', labelKey: 'logs', icon: Bug},
    {id: 'tun', label: 'TUN', icon: Shield},
    {id: 'settings', labelKey: 'settings', icon: SettingsIcon},
];

type InlineActionState = 'running' | 'done' | 'failed';

function App() {
    const [tab, setTab] = useState<TabId>('dashboard');
    const [snapshot, setSnapshot] = useState<RuntimeState>(emptySnapshot);
    const [groups, setGroups] = useState<ProxyGroup[]>([]);
    const [rules, setRules] = useState<RuleRow[]>([]);
    const [providers, setProviders] = useState<ProviderRow[]>([]);
    const [connectionSnapshot, setConnectionSnapshot] = useState<ConnectionSnapshot>(emptyConnectionSnapshot);
    const [logs, setLogs] = useState<LogLine[]>([]);
    const [query, setQuery] = useState('');
    const [notice, setNotice] = useState('');
    const [updatePrompt, setUpdatePrompt] = useState<UpdateInfo | null>(null);
    const [busy, setBusy] = useState(false);
    const [profileURL, setProfileURL] = useState('');
    const [editorProfile, setEditorProfile] = useState<Profile | null>(null);
    const [editorContent, setEditorContent] = useState('');
    const [ruleEditorProfile, setRuleEditorProfile] = useState<Profile | null>(null);
    const [ruleEditorRules, setRuleEditorRules] = useState<CustomRule[]>([]);
    const [ruleEditorPolicies, setRuleEditorPolicies] = useState<string[]>([]);
    const [settingsDraft, setSettingsDraft] = useState<Settings>(emptySettings);
    const [settingsDirty, setSettingsDirty] = useState(false);
    const [backgroundDataURL, setBackgroundDataURL] = useState('');
    const [backgrounds, setBackgrounds] = useState<BackgroundImage[]>([]);
    const [networkInterfaces, setNetworkInterfaces] = useState<NetworkInterface[]>([]);
    const [sidebarFocused, setSidebarFocused] = useState(false);
    const [testingGroup, setTestingGroup] = useState('');
    const [proxyGroupStatus, setProxyGroupStatus] = useState<Record<string, InlineActionState>>({});
    const [profileUpdateStatus, setProfileUpdateStatus] = useState<Record<string, InlineActionState>>({});
    const [providerUpdateStatus, setProviderUpdateStatus] = useState<Record<string, InlineActionState>>({});
    const [profileDropActive, setProfileDropActive] = useState(false);
    const [systemDark, setSystemDark] = useState(false);
    const [nodeEditorOpen, setNodeEditorOpen] = useState(false);
    const [chainEditorOpen, setChainEditorOpen] = useState(false);
    const [proxyNames, setProxyNames] = useState<string[]>([]);
    const [profileGroupNames, setProfileGroupNames] = useState<string[]>([]);
    const [groupAssignModal, setGroupAssignModal] = useState<
        | { mode: 'group'; title: string; subtitle: string; options: string[]; selected: string[] }
        | { mode: 'node'; title: string; subtitle: string; options: string[]; selected: string[] }
        | null
    >(null);
    const settingsSaveSeqRef = useRef(0);
    const settingsSaveQueueRef = useRef<Promise<void>>(Promise.resolve());
    const settingsSnapshotHoldUntilRef = useRef(0);
    const t = useMemo(() => getTranslator(settingsDraft.language || snapshot.settings.language), [settingsDraft.language, snapshot.settings.language]);
    const adminNotice = notice.includes('管理员') || notice.toLowerCase().includes('administrator');

    const refreshSnapshot = useCallback(async () => {
        const next = await GetSnapshot();
        const normalized = normalizeSnapshot(next as unknown as Partial<RuntimeState>);
        setSnapshot((current) => {
            if (Date.now() < settingsSnapshotHoldUntilRef.current) {
                return normalizeSnapshot({...normalized, settings: current.settings});
            }
            return normalized;
        });
    }, []);

    const refreshPageData = useCallback(async (activeTab: TabId) => {
        if (activeTab === 'dashboard') setConnectionSnapshot(await FetchConnections() as ConnectionSnapshot);
        if (activeTab === 'proxies') setGroups(await FetchProxyGroups() as ProxyGroup[]);
        if (activeTab === 'rules') setRules(await FetchRules() as RuleRow[]);
        if (activeTab === 'profiles') setProviders(await FetchProviders() as ProviderRow[]);
        if (activeTab === 'settings' || activeTab === 'tun') {
            const [nextBackgrounds, nextInterfaces] = await Promise.all([
                ListBackgroundImages() as Promise<BackgroundImage[]>,
                ListNetworkInterfaces() as Promise<NetworkInterface[]>,
            ]);
            setBackgrounds(nextBackgrounds);
            setNetworkInterfaces(nextInterfaces);
        }
        if (activeTab === 'connections') setConnectionSnapshot(await FetchConnections() as ConnectionSnapshot);
        if (activeTab === 'logs') setLogs(await GetLogs() as LogLine[]);
    }, []);

    const run = useCallback(async (task: () => Promise<unknown>, message?: string) => {
        void message;
        setBusy(true);
        setNotice('');
        try {
            await task();
            await refreshSnapshot();
            await refreshPageData(tab);
            return true;
        } catch (error) {
            setNotice(error instanceof Error ? error.message : String(error));
            return false;
        } finally {
            setBusy(false);
        }
    }, [refreshPageData, refreshSnapshot, tab]);

    const promptUpdate = useCallback(async (manual = false) => {
        try {
            const info = await CheckForUpdates() as UpdateInfo;
            if (!info.available) {
                if (manual) setNotice(t('noUpdateAvailable'));
                return;
            }
            setUpdatePrompt(info);
        } catch (error) {
            if (manual) setNotice(error instanceof Error ? error.message : String(error));
        }
    }, [t]);

    const applyUpdate = useCallback(async () => {
        setUpdatePrompt(null);
        await run(ApplyUpdate);
    }, [run]);

    const saveSettings = useCallback(async (settings: Settings) => {
        const next = normalizeSettings(settings);
        await SaveSettings(new Models.Settings(next));
        setSettingsDraft(next);
        setSnapshot((current) => normalizeSnapshot({...current, settings: next}));
    }, []);

    const persistSettings = useCallback((settings: Settings) => {
        const next = normalizeSettings(settings);
        const previous = normalizeSettings(settingsDraft);
        const seq = settingsSaveSeqRef.current + 1;
        settingsSaveSeqRef.current = seq;
        settingsSnapshotHoldUntilRef.current = Date.now() + 1500;
        setSettingsDraft(next);
        setSettingsDirty(true);
        setSnapshot((current) => normalizeSnapshot({...current, settings: next}));
        setBusy(true);
        setNotice('');

        const queued = settingsSaveQueueRef.current
            .catch(() => undefined)
            .then(() => saveSettings(next));
        settingsSaveQueueRef.current = queued;

        queued
            .then(() => {
                if (seq !== settingsSaveSeqRef.current) return;
                settingsSnapshotHoldUntilRef.current = Date.now() + 1500;
                setSettingsDraft(next);
                setSnapshot((current) => normalizeSnapshot({...current, settings: next}));
                setSettingsDirty(false);
                setBusy(false);
            })
            .catch((error) => {
                if (seq !== settingsSaveSeqRef.current) return;
                settingsSnapshotHoldUntilRef.current = Date.now() + 1500;
                setSettingsDraft(previous);
                setSnapshot((current) => normalizeSnapshot({...current, settings: previous}));
                setSettingsDirty(false);
                setNotice(error instanceof Error ? error.message : String(error));
                setBusy(false);
            });
    }, [saveSettings, settingsDraft]);

    const applySettings = useCallback((settings: Settings) => {
        persistSettings(settings);
    }, [persistSettings]);

    const disableAutomaticUpdates = useCallback(() => {
        setUpdatePrompt(null);
        applySettings({...settingsDraft, disableUpdateCheck: true});
    }, [applySettings, settingsDraft]);

    const commitSettings = useCallback((settings: Settings) => {
        persistSettings(settings);
    }, [persistSettings]);

    const activeProfileID = useMemo(() => {
        if (snapshot.activeProfileId) return snapshot.activeProfileId;
        const name = snapshot.activeProfile;
        if (!name) return '';
        const profile = snapshot.profiles.find((p) => p.name === name);
        return profile ? profile.id : '';
    }, [snapshot.activeProfile, snapshot.activeProfileId, snapshot.profiles]);

    const handleOpenNodeEditor = useCallback(() => {
        if (!activeProfileID) {
            setNotice(t('selectProfileFirst'));
            return;
        }
        setNodeEditorOpen(true);
    }, [activeProfileID, t]);

    const handleAddNode = useCallback(async (node: ProxyNodeConfig) => {
        if (!activeProfileID) {
            setNotice(t('selectProfileFirst'));
            return;
        }
        setNodeEditorOpen(false);
        const ok = await run(() => AddProxyNode(activeProfileID, new Models.ProxyNodeConfig(node)));
        if (ok) setNotice(t('nodeAdded'));
    }, [activeProfileID, run, t]);

    const handleRemoveNode = useCallback(async (group: string, nodeName: string) => {
        void group;
        if (!activeProfileID) {
            setNotice(t('selectProfileFirst'));
            return;
        }
        const ok = await run(() => RemoveProxyNode(activeProfileID, nodeName));
        if (ok) setNotice(t('nodeRemoved'));
    }, [activeProfileID, run, t]);

    const handleOpenChainEditor = useCallback(async () => {
        if (!activeProfileID) {
            setNotice(t('selectProfileFirst'));
            return;
        }
        setBusy(true);
        try {
            const [names, groupList] = await Promise.all([
                GetProfileProxyNames(activeProfileID) as Promise<string[]>,
                GetProfileProxyGroups(activeProfileID) as Promise<string[]>,
            ]);
            setProxyNames(names || []);
            setProfileGroupNames(groupList || []);
            setChainEditorOpen(true);
        } catch (error) {
            setNotice(error instanceof Error ? error.message : String(error));
        } finally {
            setBusy(false);
        }
    }, [activeProfileID, t]);

    const handleCreateChain = useCallback(async (config: RelayChainConfig) => {
        setChainEditorOpen(false);
        const ok = await run(() => AddRelayGroup(activeProfileID, new Models.RelayChainConfig(config)));
        if (ok) setNotice(t('chainCreated'));
    }, [activeProfileID, run, t]);

    const assignableCustomProxies = useMemo(() => {
        const raw = snapshot.customNodeNames || [];
        const set = new Set(raw);
        // Exclude bare relay chain group names when the concrete "<name>-chain" proxy exists.
        return raw.filter((name) => !set.has(`${name}-chain`));
    }, [snapshot.customNodeNames]);

    const handleOpenGroupNodesModal = useCallback(async (groupName: string) => {
        if (!activeProfileID) {
            setNotice(t('selectProfileFirst'));
            return;
        }
        const options = assignableCustomProxies;
        if (options.length === 0) {
            setNotice(t('noCustomNodesToAdd'));
            return;
        }
        setBusy(true);
        try {
            const membersMap = await GetCustomNodeGroupMembers(activeProfileID) as Record<string, string[]>;
            const liveGroup = groups.find((g) => g.name === groupName);
            const liveNames = new Set((liveGroup?.nodes || []).map((n) => n.name));
            const storedNames = new Set(membersMap?.[groupName] || []);
            const selected = options.filter((name) => storedNames.has(name) || liveNames.has(name));
            setGroupAssignModal({
                mode: 'group',
                title: t('manageGroupNodes'),
                subtitle: groupName,
                options,
                selected,
            });
        } catch (error) {
            setNotice(error instanceof Error ? error.message : String(error));
        } finally {
            setBusy(false);
        }
    }, [activeProfileID, assignableCustomProxies, groups, t]);

    const handleOpenNodeGroupsModal = useCallback(async (nodeName: string) => {
        if (!activeProfileID) {
            setNotice(t('selectProfileFirst'));
            return;
        }
        setBusy(true);
        try {
            const [groupList, membersMap] = await Promise.all([
                GetProfileProxyGroups(activeProfileID) as Promise<string[]>,
                GetCustomNodeGroupMembers(activeProfileID) as Promise<Record<string, string[]>>,
            ]);
            const options = (groupList || []).filter((g) => g !== 'Custom');
            const selected = options.filter((g) => {
                const stored = membersMap?.[g] || [];
                if (stored.includes(nodeName)) return true;
                const liveGroup = groups.find((item) => item.name === g);
                return Boolean(liveGroup?.nodes.some((n) => n.name === nodeName));
            });
            setGroupAssignModal({
                mode: 'node',
                title: t('addToGroup'),
                subtitle: nodeName,
                options,
                selected,
            });
        } catch (error) {
            setNotice(error instanceof Error ? error.message : String(error));
        } finally {
            setBusy(false);
        }
    }, [activeProfileID, groups, t]);

    const handleRemoveFromGroup = useCallback(async (groupName: string, nodeName: string) => {
        if (!activeProfileID) return;
        const ok = await run(() => RemoveProxyFromGroup(activeProfileID, groupName, nodeName));
        if (ok) setNotice(t('groupUpdated'));
    }, [activeProfileID, run, t]);

    const handleSaveGroupAssign = useCallback(async () => {
        if (!activeProfileID || !groupAssignModal) return;
        const modal = groupAssignModal;
        setGroupAssignModal(null);
        const ok = await run(() =>
            modal.mode === 'group'
                ? SetGroupCustomProxies(activeProfileID, modal.subtitle, modal.selected)
                : SetProxyTargetGroups(activeProfileID, modal.subtitle, modal.selected)
        );
        if (ok) setNotice(t('groupUpdated'));
    }, [activeProfileID, groupAssignModal, run, t]);

    const handleActivateProfile = useCallback(async (id: string) => {
        const target = snapshot.profiles.find((p) => p.id === id);
        const prevActiveProfile = snapshot.activeProfile;
        const prevActiveProfileId = snapshot.activeProfileId;
        if (target) {
            setSnapshot((current) => ({
                ...current,
                activeProfile: target.name,
                activeProfileId: target.id,
            }));
        }
        setGroups([]);
        setRules([]);
        const ok = await run(() => SetActiveProfile(id), t('switchedProfile'));
        if (!ok) {
            setSnapshot((current) => ({
                ...current,
                activeProfile: prevActiveProfile,
                activeProfileId: prevActiveProfileId,
            }));
            return;
        }
        setNotice(t('switchedProfile'));
        Promise.allSettled([
            FetchProxyGroups().then((next) => setGroups(next as ProxyGroup[])),
            FetchRules().then((next) => setRules(next as RuleRow[])),
            FetchProviders().then((next) => setProviders(next as ProviderRow[])),
        ]).catch(() => undefined);
    }, [run, snapshot.activeProfile, snapshot.activeProfileId, snapshot.profiles, t]);

    useEffect(() => {
        refreshSnapshot().catch((error) => setNotice(String(error)));
    }, [refreshSnapshot]);

    useEffect(() => {
        const media = window.matchMedia?.('(prefers-color-scheme: dark)');
        if (!media) return;
        const update = () => setSystemDark(media.matches);
        update();
        media.addEventListener('change', update);
        return () => media.removeEventListener('change', update);
    }, []);

    useEffect(() => {
        if (settingsDraft.disableUpdateCheck || snapshot.settings.disableUpdateCheck) return;
        const timer = window.setTimeout(() => {
            promptUpdate(false).catch(() => undefined);
        }, 2500);
        return () => window.clearTimeout(timer);
    }, [promptUpdate, settingsDraft.disableUpdateCheck, snapshot.settings.disableUpdateCheck]);

    useEffect(() => {
        if (!notice) return;
        const timer = window.setTimeout(() => setNotice(''), noticeError(notice) ? 6000 : 3500);
        return () => window.clearTimeout(timer);
    }, [notice]);

    useEffect(() => {
        if (!settingsDirty) setSettingsDraft(snapshot.settings);
    }, [settingsDirty, snapshot.settings]);

    useEffect(() => {
        const id = settingsDraft.backgroundPath;
        if (!id) {
            setBackgroundDataURL('');
            return;
        }
        let active = true;
        ReadBackgroundImageDataURL(id)
            .then((value) => {
                if (active) setBackgroundDataURL(value as string);
            })
            .catch((error) => setNotice(error instanceof Error ? error.message : String(error)));
        return () => {
            active = false;
        };
    }, [settingsDraft.backgroundPath]);

    useEffect(() => {
        refreshPageData(tab).catch(() => undefined);
        const timer = window.setInterval(() => {
            refreshSnapshot().catch(() => undefined);
            if (tab !== 'logs') {
                refreshPageData(tab).catch(() => undefined);
            }
        }, tab === 'connections' || tab === 'dashboard' ? 2000 : 4500);
        return () => window.clearInterval(timer);
    }, [refreshPageData, refreshSnapshot, tab]);

    useEffect(() => {
        const cancelLog = EventsOn('pulse:log', (entry: unknown) => {
            if (!entry || typeof entry !== 'object') return;
            const line = entry as LogLine;
            if (!line.message) return;
            setLogs((prev) => {
                const next = prev.length >= 1000 ? prev.slice(prev.length - 999) : prev.slice();
                next.push(line);
                return next;
            });
        });
        return () => {
            if (typeof cancelLog === 'function') cancelLog();
        };
    }, []);

    useEffect(() => {
        const cancel = EventsOn('pulse:state-changed', () => {
            refreshSnapshot().catch(() => undefined);
            refreshPageData(tab).catch(() => undefined);
        });
        return () => {
            if (typeof cancel === 'function') cancel();
        };
    }, [refreshPageData, refreshSnapshot, tab]);

    useEffect(() => {
        if (tab !== 'profiles') {
            setProfileDropActive(false);
            return;
        }
        OnFileDrop((_x, _y, paths) => {
            const profilePath = paths.find((path) => /\.(ya?ml)$/i.test(path));
            if (!profilePath) {
                setNotice('Only YAML profiles can be imported');
                return;
            }
            setProfileDropActive(false);
            run(() => ImportProfileFromFile(profilePath), t('profileImported'));
        }, false);
        return () => OnFileDropOff();
    }, [run, t, tab]);

    const filteredGroups = useMemo(() => {
        const value = query.trim().toLowerCase();
        if (!value) return groups;
        return groups
            .map((group) => ({
                ...group,
                nodes: group.nodes.filter((node) => `${group.name} ${node.name} ${node.type}`.toLowerCase().includes(value)),
            }))
            .filter((group) => group.nodes.length > 0 || group.name.toLowerCase().includes(value));
    }, [groups, query]);

    const filteredConnections = useMemo(() => {
        const value = query.trim().toLowerCase();
        const connections = connectionSnapshot.connections || [];
        if (!value) return connections;
        return connections.filter((item) => `${item.address} ${item.destinationIp} ${item.source} ${item.process} ${item.rule} ${item.chains}`.toLowerCase().includes(value));
    }, [connectionSnapshot.connections, query]);

    const openEditor = async (profile: Profile) => {
        setEditorProfile(profile);
        setEditorContent(await ReadProfileContent(profile.id) as string);
    };

    const openRuleEditor = async (profile: Profile) => {
        setRuleEditorProfile(profile);
        const [rules, policies] = await Promise.all([
            ReadProfileCustomRules(profile.id),
            ReadProfileRulePolicies(profile.id),
        ]);
        setRuleEditorRules(rules as CustomRule[]);
        setRuleEditorPolicies(policies as string[]);
    };

    const chooseBackground = async () => {
        setBusy(true);
        setNotice('');
        try {
            const path = await SelectBackgroundImage() as string;
            if (!path) return;
            const dataURL = await ReadBackgroundImageDataURL(path) as string;
            const next = normalizeSettings({...settingsDraft, backgroundPath: path});
            setSettingsDraft(next);
            setSettingsDirty(true);
            setBackgroundDataURL(dataURL);
            setBackgrounds(await ListBackgroundImages() as BackgroundImage[]);
            persistSettings(next);
        } catch (error) {
            setNotice(error instanceof Error ? error.message : String(error));
        } finally {
            setBusy(false);
        }
    };

    const clearBackground = () => {
        setBackgroundDataURL('');
        applySettings({...settingsDraft, backgroundPath: ''});
    };

    const deleteBackground = async (id: string) => {
        await run(async () => {
            await DeleteBackgroundImage(id);
            const next = settingsDraft.backgroundPath === id ? normalizeSettings({...settingsDraft, backgroundPath: ''}) : settingsDraft;
            if (next.backgroundPath !== settingsDraft.backgroundPath) {
                persistSettings(next);
                setBackgroundDataURL('');
            }
            setBackgrounds(await ListBackgroundImages() as BackgroundImage[]);
        });
    };

    const testProxyGroup = async (group: string) => {
        setTestingGroup(group);
        setProxyGroupStatus((current) => ({...current, [group]: 'running'}));
        try {
            const ok = await run(() => TestProxyGroup(group));
            if (ok) {
                setProxyGroupStatus((current) => ({...current, [group]: 'done'}));
                window.setTimeout(() => setProxyGroupStatus((current) => {
                    const next = {...current};
                    if (next[group] === 'done') delete next[group];
                    return next;
                }), 1200);
            } else {
                setProxyGroupStatus((current) => ({...current, [group]: 'failed'}));
                window.setTimeout(() => setProxyGroupStatus((current) => {
                    const next = {...current};
                    if (next[group] === 'failed') delete next[group];
                    return next;
                }), 1400);
            }
        } finally {
            setTestingGroup('');
        }
    };

    const updateProfileInline = async (id: string, useProxy?: boolean) => {
        setProfileUpdateStatus((current) => ({...current, [id]: 'running'}));
        const ok = await run(() => useProxy === undefined ? UpdateProfile(id) : UpdateProfileWithProxy(id, useProxy));
        if (ok) {
            setProfileUpdateStatus((current) => ({...current, [id]: 'done'}));
            window.setTimeout(() => setProfileUpdateStatus((current) => {
                const next = {...current};
                if (next[id] === 'done') delete next[id];
                return next;
            }), 1200);
        } else {
            setProfileUpdateStatus((current) => ({...current, [id]: 'failed'}));
            window.setTimeout(() => setProfileUpdateStatus((current) => {
                const next = {...current};
                if (next[id] === 'failed') delete next[id];
                return next;
            }), 1400);
        }
    };

    const updateProviderInline = async (name: string) => {
        setProviderUpdateStatus((current) => ({...current, [name]: 'running'}));
        const ok = await run(() => UpdateProvider(name));
        if (ok) {
            setProviderUpdateStatus((current) => ({...current, [name]: 'done'}));
            window.setTimeout(() => setProviderUpdateStatus((current) => {
                const next = {...current};
                if (next[name] === 'done') delete next[name];
                return next;
            }), 1200);
        } else {
            setProviderUpdateStatus((current) => ({...current, [name]: 'failed'}));
            window.setTimeout(() => setProviderUpdateStatus((current) => {
                const next = {...current};
                if (next[name] === 'failed') delete next[name];
                return next;
            }), 1400);
        }
    };

    const backgroundStyle = {
        backgroundImage: backgroundDataURL ? `url(${JSON.stringify(backgroundDataURL)})` : 'none',
        filter: `blur(${Math.max(0, Math.min(40, settingsDraft.backgroundBlur || 0))}px)`,
    } as CSSProperties;
    const surfaceAlpha = Math.max(0, Math.min(100, settingsDraft.backgroundOpacity ?? 62)) / 100;
    const shellStyle = {
        '--surface-alpha': `${surfaceAlpha}`,
        '--surface-soft-alpha': `${Math.max(.15, surfaceAlpha - .04)}`,
        '--surface-strong-alpha': `${Math.min(1, surfaceAlpha + .08)}`,
        '--surface-button-alpha': `${Math.max(.12, surfaceAlpha - .20)}`,
        '--surface-success-alpha': `${Math.min(1, surfaceAlpha + .06)}`,
        '--surface-danger-alpha': `${Math.min(1, surfaceAlpha + .10)}`,
    } as CSSProperties;
    const geodataVisible = snapshot.geodata.checking || (!snapshot.geodata.ready && Boolean(snapshot.geodata.message));
    const geodataProgress = snapshot.geodata.total > 0
        ? Math.min(100, Math.max(0, (snapshot.geodata.downloaded / snapshot.geodata.total) * 100))
        : 0;
    const serviceUpdateVisible = snapshot.serviceUpdateAvailable && snapshot.serviceEmbeddedCore;
    const serviceNumberText = snapshot.serviceBuildNumber
        ? `${snapshot.serviceBuildNumber} -> ${snapshot.serviceCurrentNumber || '?'}`
        : snapshot.serviceCurrentNumber || '';

    const selectedTheme = settingsDraft.theme || 'system';
    const themeMode = selectedTheme === 'system' ? (systemDark ? 'dark' : 'light') : selectedTheme;
    const shellClass = [
        'shell',
        themeMode === 'dark' ? 'darkTheme' : 'lightTheme',
        backgroundDataURL ? 'hasBackground' : '',
    ].filter(Boolean).join(' ');

    return (
        <main className={shellClass} style={shellStyle}>
            <div className="backgroundLayer" aria-hidden="true" style={backgroundStyle}/>
            <div className="backgroundOverlay" aria-hidden="true"/>
            <aside
                className={sidebarFocused ? 'sidebar expanded' : 'sidebar'}
                onMouseEnter={() => setSidebarFocused(true)}
                onMouseLeave={(event) => {
                    if (event.currentTarget.contains(document.activeElement)) {
                        (document.activeElement as HTMLElement | null)?.blur();
                    }
                    setSidebarFocused(false);
                }}
                onFocus={() => setSidebarFocused(true)}
                onBlur={(event) => {
                    if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setSidebarFocused(false);
                }}
            >
                <div className="brand">
                    <Cat size={28}/>
                    <div>
                        <strong>Pulse</strong>
                        <span>mihomo</span>
                    </div>
                </div>
                <nav>
                    {tabs.map((item) => {
                        const Icon = item.icon;
                        return (
                            <button className={tab === item.id ? 'active' : ''} key={item.id} onClick={(event) => {
                                setTab(item.id);
                                event.currentTarget.blur();
                                setSidebarFocused(false);
                            }}>
                                <Icon size={18}/>
                                <span>{item.label || (item.labelKey ? t(item.labelKey) : item.id)}</span>
                            </button>
                        );
                    })}
                </nav>
                <div className="sidebarFooter">
                    <StatusPill ok={snapshot.running} label={snapshot.running ? t('coreRunning') : t('coreStopped')}/>
                    <StatusPill ok={snapshot.apiReachable} label={snapshot.apiReachable ? t('apiConnected') : t('apiDisconnected')}/>
                    <span className="appVersion">{snapshot.version}</span>
                </div>
            </aside>

            <section className="workspace">
                <header className="topbar">
                    <div className="topbarTitle">
                        <h1>{tabs.find((item) => item.id === tab)?.label || t(tabs.find((item) => item.id === tab)?.labelKey || 'dashboard')}</h1>
                        <p>{snapshot.activeProfile || 'Direct'}</p>
                    </div>
                    <div className="actions">
                        <button className="iconButton" title={t('refresh')} disabled={busy} onClick={() => run(async () => refreshPageData(tab))}>
                            <RefreshCcw size={18}/>
                        </button>
                        {snapshot.running ? (
                            <button className="danger" disabled={busy} onClick={() => run(StopCore, t('coreStopped'))}>
                                <CircleStop size={17}/>{t('stopped')}
                            </button>
                        ) : (
                            <button className="primary" disabled={busy} onClick={() => run(StartCore, t('coreStarted'))}>
                                <Play size={17}/>{t('start')}
                            </button>
                        )}
                        <div className="windowControls" aria-label="window controls">
                            <button className="chromeButton" title={t('minimize')} onClick={() => run(MinimizeWindow)}>
                                <Minus size={15}/>
                            </button>
                            <button className="chromeButton" title={t('maximize')} onClick={WindowToggleMaximise}>
                                <Maximize2 size={14}/>
                            </button>
                            <button className="chromeButton close" title={snapshot.settings.closeBehavior === 'exit' ? t('exit') : t('hideToTray')} onClick={() => run(CloseWindow)}>
                                <X size={15}/>
                            </button>
                        </div>
                    </div>
                </header>

                {(notice || geodataVisible || serviceUpdateVisible) && (
                    <div className="noticeStack">
                        {notice && (
                            <div className={noticeError(notice) ? 'notice error' : 'notice'}>
                                <span>{notice}</span>
                                {adminNotice && (
                                    <button className="noticeAction" onClick={() => run(RelaunchAsAdministrator)}>
                                        <Shield size={14}/>
                                        {settingsDraft.language === 'en' ? 'Restart as admin' : '管理员重启'}
                                    </button>
                                )}
                            </div>
                        )}
                        {serviceUpdateVisible && (
                            <div className="notice serviceNotice">
                                <span>{t('serviceUpdateAvailable')}{serviceNumberText ? ` (${serviceNumberText})` : ''}</span>
                                <button className="noticeAction" disabled={busy} onClick={() => run(UpdateStartupService)}>
                                    <Shield size={14}/>
                                    {t('updateService')}
                                </button>
                            </div>
                        )}
                        {geodataVisible && (
                            <div className={snapshot.geodata.checking ? 'notice geodataNotice' : 'notice geodataNotice error'}>
                                <div>
                                    <strong>{snapshot.geodata.file || 'Geodata'}</strong>
                                    <span>
                                        {snapshot.geodata.total > 0
                                            ? `${formatBytes(snapshot.geodata.downloaded)} / ${formatBytes(snapshot.geodata.total)}`
                                            : snapshot.geodata.message}
                                    </span>
                                </div>
                                {snapshot.geodata.total > 0 && (
                                    <div className="usageBar">
                                        <span style={{width: `${geodataProgress}%`}}/>
                                    </div>
                                )}
                            </div>
                        )}
                    </div>
                )}

                {tab === 'dashboard' && (
                    <DashboardPage
                        snapshot={snapshot}
                        connections={connectionSnapshot}
                        t={t}
                        onRestart={() => run(RestartCore, t('coreRestarted'))}
                        onOpenMihomo={() => run(() => OpenURL('https://github.com/Admirepowered/clash'))}
                        onExit={() => run(ExitKeepServiceRunning)}
                    />
                )}

                {tab === 'proxies' && (
                    <ProxiesPage
                        groups={filteredGroups}
                        query={query}
                        t={t}
                        testingGroup={testingGroup}
                        groupStatus={proxyGroupStatus}
                        onQueryChange={setQuery}
                        onSelect={(group, node) => run(() => SelectProxy(group, node))}
                        onTestGroup={(group) => testProxyGroup(group)}
                        onTestNode={(group, node) => run(() => TestProxyNode(group, node), t('delayTested'))}
                        onAddNode={handleOpenNodeEditor}
                        onCreateChain={handleOpenChainEditor}
                        onRemoveNode={handleRemoveNode}
                        onManageGroupNodes={handleOpenGroupNodesModal}
                        onManageNodeGroups={handleOpenNodeGroupsModal}
                        onRemoveFromGroup={handleRemoveFromGroup}
                        customNodeNames={snapshot.customNodeNames}
                    />
                )}

                {tab === 'profiles' && (
                    <ProfilesPage
                        snapshot={snapshot}
                        providers={providers}
                        profileURL={profileURL}
                        t={t}
                        onProfileURLChange={setProfileURL}
                        dropActive={profileDropActive}
                        updatingProfiles={profileUpdateStatus}
                        updatingProviders={providerUpdateStatus}
                        onOpenGithub={() => run(() => OpenURL('https://github.com/Admirepowered/Pulse'))}
                        onActivate={handleActivateProfile}
                        onEdit={openEditor}
                        onRename={(profile, name) => run(() => RenameProfile(profile.id, name))}
                        onUpdateSource={(profile, source) => run(() => UpdateProfileSource(profile.id, source))}
                        onUpdateProfile={updateProfileInline}
                        onCopySource={(source) => navigator.clipboard?.writeText(source)}
                        onDeleteProfile={(id) => run(() => DeleteProfile(id), t('profileDeleted'))}
                        onUpdateProvider={updateProviderInline}
                        onAddSubscription={() => run(async () => {
                            await AddProfileFromURL('', profileURL);
                            setProfileURL('');
                        }, t('subscriptionAdded'))}
                        onToggleSubscriptionProxy={(enabled) => applySettings({...settingsDraft, subscriptionProxy: enabled})}
                        onDropActiveChange={setProfileDropActive}
                    />
                )}

                {tab === 'rules' && (
                    <RulesPage
                        rules={rules}
                        profiles={snapshot.profiles}
                        activeProfile={snapshot.activeProfile}
                        t={t}
                        onEditCustomRules={openRuleEditor}
                    />
                )}

                {tab === 'connections' && (
                    <ConnectionsPage
                        snapshot={connectionSnapshot}
                        connections={filteredConnections}
                        query={query}
                        t={t}
                        onQueryChange={setQuery}
                        onCloseAll={() => run(CloseAllConnections, t('connectionCleared'))}
                        onClose={(id) => run(() => CloseConnection(id), t('connectionClosed'))}
                    />
                )}

                {tab === 'logs' && (
                    <LogsPage
                        logs={logs.length ? logs : snapshot.recentLogs}
                        serviceLogUrl={snapshot.serviceLogUrl}
                        onOpenUrl={(url) => run(() => OpenURL(url))}
                        onClear={() => setLogs([])}
                    />
                )}

                {tab === 'tun' && (
                    <TunPage
                        settings={settingsDraft}
                        interfaces={networkInterfaces}
                        onChange={(settings) => {
                            setSettingsDraft(settings);
                            setSettingsDirty(true);
                        }}
                        onCommit={commitSettings}
                    />
                )}

                {tab === 'settings' && (
                    <SettingsPage
                        settings={settingsDraft}
                        platform={snapshot.platform}
                        backgrounds={backgrounds}
                        t={t}
                        appEmbeddedCore={snapshot.appEmbeddedCore}
                        serviceEmbeddedCore={snapshot.serviceEmbeddedCore}
                        coreModeImplementation={snapshot.coreModeImplementation}
                        onChange={(settings) => {
                            setSettingsDraft(settings);
                            setSettingsDirty(true);
                        }}
                        onApply={applySettings}
                        onCommit={commitSettings}
                        onOpenDir={() => run(OpenDataDirectory)}
                        onChooseBackground={chooseBackground}
                        onClearBackground={clearBackground}
                        onSelectBackground={(id) => applySettings({...settingsDraft, backgroundPath: id})}
                        onDeleteBackground={(id) => deleteBackground(id)}
                        onCheckUpdates={() => promptUpdate(true)}
                    />
                )}
            </section>

            {editorProfile && (
                <div className="modalBackdrop">
                    <div className="modal">
                        <div className="panelHead">
                            <div>
                                <h2>{editorProfile.name}</h2>
                                <span>{editorProfile.path}</span>
                            </div>
                            <button className="iconButton" onClick={() => setEditorProfile(null)}>
                                <X size={18}/>
                            </button>
                        </div>
                        <YamlEditor value={editorContent} onChange={setEditorContent}/>
                        <div className="modalActions">
                            <button onClick={() => setEditorProfile(null)}>{t('cancel')}</button>
                            <button className="primary" onClick={() => run(async () => {
                                await SaveProfileContent(editorProfile.id, editorContent);
                                setEditorProfile(null);
                            }, t('profileSaved'))}>
                                <Save size={17}/>{t('save')}
                            </button>
                        </div>
                    </div>
                </div>
            )}

            {updatePrompt && (
                <div className="modalBackdrop">
                    <div className="modal updateModal">
                        <div className="panelHead">
                            <div>
                                <h2>{t('updateAvailable')}</h2>
                                <span>{updatePrompt.latestVersion}</span>
                            </div>
                            <button className="iconButton" onClick={() => setUpdatePrompt(null)}>
                                <X size={18}/>
                            </button>
                        </div>
                        <div className="updateCard">
                            <Download size={24}/>
                            <div>
                                <strong>{updatePrompt.assetName || updatePrompt.latestVersion}</strong>
                                <span>{updatePrompt.message}</span>
                            </div>
                        </div>
                        <div className="modalActions">
                            <button onClick={disableAutomaticUpdates}>{t('dontCheckAgain')}</button>
                            <button onClick={() => setUpdatePrompt(null)}>{t('updateLater')}</button>
                            <button className="primary" onClick={applyUpdate}>
                                <Download size={17}/>{t('updateNow')}
                            </button>
                        </div>
                    </div>
                </div>
            )}

            {ruleEditorProfile && (
                <div className="modalBackdrop">
                    <div className="modal compactModal">
                        <div className="panelHead">
                            <div>
                                <h2>{t('customRules')}</h2>
                                <span>{ruleEditorProfile.name}</span>
                            </div>
                            <button className="iconButton" onClick={() => setRuleEditorProfile(null)}>
                                <X size={18}/>
                            </button>
                        </div>
                        <p className="hintText">{t('customRulesHint')}</p>
                        <CustomRulesEditor rules={ruleEditorRules} policies={ruleEditorPolicies} t={t} onChange={setRuleEditorRules}/>
                        <div className="modalActions">
                            <button onClick={() => setRuleEditorProfile(null)}>{t('cancel')}</button>
                            <button className="primary" onClick={() => run(async () => {
                                await SaveProfileCustomRules(ruleEditorProfile.id, ruleEditorRules);
                                setRuleEditorProfile(null);
                                if (tab === 'rules') setRules(await FetchRules() as RuleRow[]);
                            }, t('profileSaved'))}>
                                <Save size={17}/>{t('save')}
                            </button>
                        </div>
                    </div>
                </div>
            )}

            {nodeEditorOpen && (
                <NodeEditorModal
                    t={t}
                    onSave={(node) => { handleAddNode(node); }}
                    onClose={() => setNodeEditorOpen(false)}
                />
            )}

            {chainEditorOpen && (
                <RelayChainModal
                    t={t}
                    proxyNames={proxyNames}
                    groupNames={profileGroupNames}
                    onSave={(config) => { handleCreateChain(config); }}
                    onClose={() => setChainEditorOpen(false)}
                />
            )}

            {groupAssignModal && (
                <div className="modalBackdrop">
                    <div className="modal compactModal">
                        <div className="panelHead">
                            <div>
                                <h2>{groupAssignModal.title}</h2>
                                <span>{groupAssignModal.subtitle}</span>
                            </div>
                            <button className="iconButton" onClick={() => setGroupAssignModal(null)}>
                                <X size={18}/>
                            </button>
                        </div>
                        <div className="groupCheckGrid">
                            {groupAssignModal.options.map((option) => {
                                const checked = groupAssignModal.selected.includes(option);
                                return (
                                    <button
                                        type="button"
                                        key={option}
                                        className={checked ? 'groupCheckItem checked' : 'groupCheckItem'}
                                        onClick={() => setGroupAssignModal((current) => {
                                            if (!current) return current;
                                            const next = current.selected.includes(option)
                                                ? current.selected.filter((item) => item !== option)
                                                : [...current.selected, option];
                                            return {...current, selected: next};
                                        })}
                                    >
                                        <span>{option}</span>
                                        {checked && <span className="groupCheckMark">✓</span>}
                                    </button>
                                );
                            })}
                        </div>
                        <div className="modalActions">
                            <button onClick={() => setGroupAssignModal(null)}>{t('cancel')}</button>
                            <button className="primary" onClick={handleSaveGroupAssign}>
                                <Save size={17}/>{t('save')}
                            </button>
                        </div>
                    </div>
                </div>
            )}

        </main>
    );
}

export default App;
