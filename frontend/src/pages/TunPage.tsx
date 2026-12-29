import {useEffect, useMemo, useState} from 'react';
import {Toggle} from '../components/common';
import type {NetworkInterface, Settings} from '../types';

type TunPageProps = {
    settings: Settings;
    interfaces: NetworkInterface[];
    onChange: (settings: Settings) => void;
    onCommit: (settings: Settings) => void;
};

const tunModes = [
    {
        id: 'wintun',
        title: 'Wintun 模式',
        badge: '推荐',
        description: '高性能三层虚拟网卡，内嵌官方签名 wintun.dll，低延迟且免单独安装。',
    },
    {
        id: 'tap',
        title: 'TAP-Windows6 模式',
        badge: 'OpenVPN',
        description: '二层以太网兼容虚拟网卡，内嵌 OpenVPN WHQL 签名驱动安装器，兼容性更广。',
    },
] as const;

export function TunPage({settings, interfaces, onChange, onCommit}: TunPageProps) {
    const draft = <K extends keyof Settings>(key: K, value: Settings[K]) => onChange({...settings, [key]: value});
    const commit = <K extends keyof Settings>(key: K, value: Settings[K]) => onCommit({...settings, [key]: value});
    const activeDriver = settings.tunDriver === 'tap' ? 'tap' : 'wintun';
    const interfaceOptions = useMemo(() => interfaces.map((item) => ({
        value: item.name,
        label: `${item.displayName || item.name}${item.addresses?.length ? ` - ${item.addresses[0]}` : ''}`,
    })), [interfaces]);

    return (
        <section className="tunPage">
            <article className="panel formPanel tunPrimaryPanel">
                <div className="panelHead">
                    <h2>TUN 虚拟网卡</h2>
                </div>

                <Toggle
                    label="启用 TUN 模式（需管理员权限或服务模式）"
                    checked={settings.tunEnabled}
                    onChange={(value) => commit('tunEnabled', value)}
                />

                <div className="field">
                    <span>TUN 驱动模式</span>
                    <div className="tunModeGrid">
                        {tunModes.map((mode) => {
                            const selected = activeDriver === mode.id;
                            return (
                                <button
                                    key={mode.id}
                                    type="button"
                                    className={`tunModeCard${selected ? ' active' : ''}`}
                                    onClick={() => commit('tunDriver', mode.id)}
                                >
                                    <div className="tunModeCardHead">
                                        <strong>{mode.title}</strong>
                                        <span className="tunModeBadge">{mode.badge}</span>
                                    </div>
                                    <p>{mode.description}</p>
                                </button>
                            );
                        })}
                    </div>
                </div>

                <div className="tunToggleGrid">
                    <Toggle
                        label="自动配置路由 (auto-route)"
                        checked={settings.tunAutoRoute}
                        onChange={(value) => commit('tunAutoRoute', value)}
                    />
                    <Toggle
                        label="自动检测出口网卡"
                        checked={settings.tunAutoDetectInterface}
                        onChange={(value) => commit('tunAutoDetectInterface', value)}
                    />
                </div>

                <label className="field">
                    <span>出口网卡（留空自动检测）</span>
                    <select
                        className="selectControl wideSelect"
                        value={settings.tunInterface || ''}
                        onChange={(event) => commit('tunInterface', event.target.value)}
                    >
                        <option value="">自动检测</option>
                        {interfaceOptions.map((item) => (
                            <option key={item.value} value={item.value}>{item.label}</option>
                        ))}
                    </select>
                </label>
            </article>

            <details className="panel tunDetails">
                <summary>高级选项</summary>
                <div className="formPanel">
                    <div className="tunFieldGrid">
                        <AutoTextField
                            label="设备名称 (device)"
                            value={settings.tunDevice}
                            placeholder="Clash"
                            onDraft={(value) => draft('tunDevice', value)}
                            onCommit={(value) => commit('tunDevice', value)}
                        />
                        <AutoTextField
                            label="IPv4 地址 (inet4-address)"
                            value={settings.tunInet4Address}
                            placeholder="198.18.0.1/30"
                            onDraft={(value) => draft('tunInet4Address', value)}
                            onCommit={(value) => commit('tunInet4Address', value)}
                        />
                        <AutoNumberField
                            label="最大传输单元 (MTU)"
                            value={settings.tunMTU}
                            placeholder="9000"
                            onCommit={(value) => commit('tunMTU', value)}
                        />
                    </div>
                    <AutoListField
                        label="DNS 劫持 (dns-hijack)"
                        value={settings.tunDNSHijack}
                        placeholder="any:53"
                        onDraft={(value) => draft('tunDNSHijack', value)}
                        onCommit={(value) => commit('tunDNSHijack', value)}
                    />
                </div>
            </details>
        </section>
    );
}

function AutoTextField({label, value, placeholder, onDraft, onCommit}: {
    label: string;
    value: string;
    placeholder?: string;
    onDraft: (value: string) => void;
    onCommit: (value: string) => void;
}) {
    const [draft, setDraft] = useState(value || '');
    useEffect(() => setDraft(value || ''), [value]);
    return (
        <label className="field">
            <span>{label}</span>
            <input
                value={draft}
                placeholder={placeholder}
                onChange={(event) => {
                    setDraft(event.target.value);
                    onDraft(event.target.value);
                }}
                onBlur={() => onCommit(draft)}
                onKeyDown={(event) => {
                    if (event.key === 'Enter') event.currentTarget.blur();
                }}
            />
        </label>
    );
}

function AutoNumberField({label, value, placeholder, onCommit}: {
    label: string;
    value: number;
    placeholder?: string;
    onCommit: (value: number) => void;
}) {
    const [draft, setDraft] = useState(value ? String(value) : '');
    useEffect(() => setDraft(value ? String(value) : ''), [value]);
    const commit = () => {
        const next = Number(draft);
        onCommit(Number.isFinite(next) && next > 0 ? Math.floor(next) : 0);
    };
    return (
        <label className="field">
            <span>{label}</span>
            <input
                type="number"
                min="0"
                value={draft}
                placeholder={placeholder}
                onChange={(event) => setDraft(event.target.value)}
                onBlur={commit}
                onKeyDown={(event) => {
                    if (event.key === 'Enter') event.currentTarget.blur();
                }}
            />
        </label>
    );
}

function AutoListField({label, value, placeholder, onDraft, onCommit}: {
    label: string;
    value: string[];
    placeholder?: string;
    onDraft: (value: string[]) => void;
    onCommit: (value: string[]) => void;
}) {
    const [draft, setDraft] = useState((value || []).join('\n'));
    useEffect(() => setDraft((value || []).join('\n')), [value]);
    return (
        <label className="field">
            <span>{label}</span>
            <textarea
                value={draft}
                placeholder={placeholder}
                onChange={(event) => {
                    setDraft(event.target.value);
                    onDraft(textToList(event.target.value));
                }}
                onBlur={() => onCommit(textToList(draft))}
            />
        </label>
    );
}

function textToList(value: string) {
    return value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
}
