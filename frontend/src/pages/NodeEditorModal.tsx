import {Plus, X} from 'lucide-react';
import {useState} from 'react';
import type {Translator} from '../i18n';
import type {ProxyNodeConfig} from '../types';

const PROTOCOL_FIELDS: Record<string, string[]> = {
    ss: ['server', 'port', 'cipher', 'password', 'udp'],
    vmess: ['server', 'port', 'uuid', 'alterId', 'cipher', 'network', 'tls', 'sni', 'skipVerify', 'udp'],
    vless: ['server', 'port', 'uuid', 'network', 'tls', 'sni', 'skipVerify', 'udp'],
    trojan: ['server', 'port', 'password', 'network', 'sni', 'skipVerify', 'udp'],
    socks5: ['server', 'port', 'username', 'password', 'tls', 'skipVerify', 'udp'],
    http: ['server', 'port', 'username', 'password', 'tls', 'sni', 'skipVerify'],
    hysteria2: ['server', 'port', 'password', 'sni', 'skipVerify', 'udp'],
    tuic: ['server', 'port', 'uuid', 'password', 'sni', 'skipVerify', 'udp'],
};

const PROTOCOLS = Object.keys(PROTOCOL_FIELDS);
const NETWORK_OPTIONS = ['tcp', 'ws', 'grpc', 'h2'];
const SS_CIPHER_OPTIONS = [
    'aes-256-gcm',
    'aes-128-gcm',
    'chacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm',
    '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305',
    'none',
];
const VMESS_CIPHER_OPTIONS = ['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none', 'zero'];

function defaultCipherFor(type: string): string {
    if (type === 'ss') return 'aes-256-gcm';
    if (type === 'vmess') return 'auto';
    return '';
}

function cipherOptionsFor(type: string): string[] {
    return type === 'vmess' ? VMESS_CIPHER_OPTIONS : SS_CIPHER_OPTIONS;
}

function autoName(type: string, server: string, port: number): string {
    if (!type || !server.trim()) return '';
    const abbr: Record<string, string> = {ss: 'SS', vmess: 'VM', vless: 'VL', trojan: 'TJ', socks5: 'S5', http: 'HTTP', hysteria2: 'HY2', tuic: 'TUIC'};
    return `${abbr[type] || type.toUpperCase()} ${server.trim()}:${port || ''}`;
}

function Field({label, children}: {label: string; children: React.ReactNode}) {
    return <label className="field">{label}{children}</label>;
}

export function NodeEditorModal({t, onSave, onClose}: {
    t: Translator;
    onSave: (node: ProxyNodeConfig) => void;
    onClose: () => void;
}) {
    const [node, setNode] = useState<ProxyNodeConfig>({
        name: '',
        type: 'ss',
        server: '',
        port: 0,
        cipher: defaultCipherFor('ss'),
        network: 'tcp',
        tls: false,
        udp: true,
    });
    const [nameCustomized, setNameCustomized] = useState(false);

    const showFields = PROTOCOL_FIELDS[node.type] || PROTOCOL_FIELDS.ss;
    const visible = (key: string) => showFields.includes(key);
    const network = node.network || 'tcp';
    const showWsHost = visible('network') && (network === 'ws' || network === 'h2');
    const showWsPath = visible('network') && (network === 'ws' || network === 'h2' || network === 'grpc');

    const handleTypeChange = (nextType: string) => {
        setNode((prev) => {
            const next: ProxyNodeConfig = {
                name: nameCustomized ? prev.name : autoName(nextType, prev.server, prev.port),
                type: nextType,
                server: prev.server,
                port: prev.port,
                cipher: defaultCipherFor(nextType),
                alterId: 0,
                network: 'tcp',
                tls: false,
                skipVerify: false,
                udp: prev.udp ?? true,
            };
            return next;
        });
    };

    const set = (key: keyof ProxyNodeConfig, value: string | number | boolean) => {
        if (key === 'name') {
            setNameCustomized(Boolean(String(value).trim()));
        }
        setNode((prev) => {
            const next = {...prev, [key]: value};
            if (!nameCustomized && (key === 'server' || key === 'port')) {
                next.name = autoName(next.type, next.server, next.port);
            }
            if (key === 'sni' && typeof value === 'string' && value.trim() && (next.type === 'vmess' || next.type === 'vless' || next.type === 'http')) {
                next.tls = true;
            }
            return next;
        });
    };

    const handleSubmit = () => {
        const cleaned: ProxyNodeConfig = {
            ...node,
            name: (node.name || autoName(node.type, node.server, node.port)).trim(),
            server: node.server.trim(),
            port: Number(node.port),
            password: node.password?.trim() || '',
            cipher: visible('cipher') ? (node.cipher || defaultCipherFor(node.type)) : '',
            uuid: visible('uuid') ? (node.uuid?.trim() || '') : '',
            alterId: visible('alterId') ? Number(node.alterId || 0) : 0,
            username: visible('username') ? (node.username?.trim() || '') : '',
            network: visible('network') ? (node.network || 'tcp') : '',
            wsHost: showWsHost ? (node.wsHost?.trim() || '') : '',
            wsPath: showWsPath ? (node.wsPath?.trim() || '') : '',
            tls: visible('tls') ? Boolean(node.tls) : false,
            sni: visible('sni') ? (node.sni?.trim() || '') : '',
            skipVerify: visible('skipVerify') ? Boolean(node.skipVerify) : false,
            udp: visible('udp') ? Boolean(node.udp) : false,
        };
        onSave(cleaned);
    };

    const canSubmit = (() => {
        if (!node.type || !node.server.trim() || !node.port || node.port <= 0 || node.port > 65535) return false;
        switch (node.type) {
            case 'ss':
                return Boolean(node.password?.trim());
            case 'vmess':
            case 'vless':
                return Boolean(node.uuid?.trim());
            case 'trojan':
            case 'hysteria2':
                return Boolean(node.password?.trim());
            case 'tuic':
                return Boolean(node.uuid?.trim() && node.password?.trim());
            default:
                return true;
        }
    })();

    return (
        <div className="modalBackdrop">
            <div className="modal">
                <div className="panelHead">
                    <div>
                        <h2>{t('addNode')}</h2>
                        <span>{t('protocol')}</span>
                    </div>
                    <button className="iconButton" onClick={onClose}><X size={18}/></button>
                </div>
                <div className="nodeEditorForm">
                    <Field label={t('protocol')}>
                        <select className="selectControl wideSelect" value={node.type} onChange={(e) => handleTypeChange(e.target.value)}>
                            {PROTOCOLS.map((p) => <option key={p} value={p}>{p}</option>)}
                        </select>
                    </Field>
                    <Field label={t('name')}>
                        <input type="text" autoComplete="off" value={node.name} onChange={(e) => set('name', e.target.value)} placeholder={autoName(node.type, node.server, node.port)}/>
                    </Field>
                    {visible('server') && <Field label={t('server')}><input type="text" autoComplete="off" value={node.server} onChange={(e) => set('server', e.target.value)} placeholder="1.2.3.4 / example.com"/></Field>}
                    {visible('port') && <Field label={t('port')}><input type="number" autoComplete="off" value={node.port || ''} onChange={(e) => set('port', Number(e.target.value))}/></Field>}
                    {visible('username') && <Field label={t('username')}><input type="text" autoComplete="off" value={node.username || ''} onChange={(e) => set('username', e.target.value)}/></Field>}
                    {visible('password') && <Field label={t('password')}><input type="text" autoComplete="off" value={node.password || ''} onChange={(e) => set('password', e.target.value)}/></Field>}
                    {visible('cipher') && (
                        <Field label={t('cipher')}>
                            <select className="selectControl wideSelect" value={node.cipher || defaultCipherFor(node.type)} onChange={(e) => set('cipher', e.target.value)}>
                                {cipherOptionsFor(node.type).map((c) => <option key={c} value={c}>{c}</option>)}
                            </select>
                        </Field>
                    )}
                    {visible('uuid') && <Field label={t('uuid')}><input type="text" value={node.uuid || ''} onChange={(e) => set('uuid', e.target.value)}/></Field>}
                    {visible('alterId') && <Field label={t('alterId')}><input type="number" value={node.alterId || 0} onChange={(e) => set('alterId', Number(e.target.value))}/></Field>}
                    {visible('network') && (
                        <Field label={t('network')}>
                            <select className="selectControl wideSelect" value={network} onChange={(e) => set('network', e.target.value)}>
                                {NETWORK_OPTIONS.map((n) => <option key={n} value={n}>{n}</option>)}
                            </select>
                        </Field>
                    )}
                    {showWsHost && <Field label={t('wsHost')}><input type="text" value={node.wsHost || ''} onChange={(e) => set('wsHost', e.target.value)}/></Field>}
                    {showWsPath && (
                        <Field label={network === 'grpc' ? t('grpcServiceName') : t('wsPath')}>
                            <input type="text" value={node.wsPath || ''} onChange={(e) => set('wsPath', e.target.value)}/>
                        </Field>
                    )}
                    {visible('tls') && (
                        <label className="toggle">
                            <span>{t('tls')}</span>
                            <input type="checkbox" checked={node.tls || false} onChange={(e) => set('tls', e.target.checked)}/>
                            <i/>
                        </label>
                    )}
                    {visible('sni') && <Field label={t('sni')}><input type="text" autoComplete="off" value={node.sni || ''} onChange={(e) => set('sni', e.target.value)}/></Field>}
                    {visible('skipVerify') && (
                        <label className="toggle">
                            <span>{t('skipVerify')}</span>
                            <input type="checkbox" checked={node.skipVerify || false} onChange={(e) => set('skipVerify', e.target.checked)}/>
                            <i/>
                        </label>
                    )}
                    {visible('udp') && (
                        <label className="toggle">
                            <span>{t('udp')}</span>
                            <input type="checkbox" checked={node.udp || false} onChange={(e) => set('udp', e.target.checked)}/>
                            <i/>
                        </label>
                    )}
                </div>
                <div className="modalActions">
                    <button onClick={onClose}>{t('cancel')}</button>
                    <button className="primary" onClick={handleSubmit} disabled={!canSubmit}>
                        <Plus size={17}/>{t('addNode')}
                    </button>
                </div>
            </div>
        </div>
    );
}
