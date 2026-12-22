import {Check, Link, X} from 'lucide-react';
import {useMemo, useState} from 'react';
import type {Translator} from '../i18n';
import type {RelayChainConfig} from '../types';

export function RelayChainModal({t, proxyNames, groupNames, onSave, onClose}: {
    t: Translator;
    proxyNames: string[];
    groupNames: string[];
    onSave: (config: RelayChainConfig) => void;
    onClose: () => void;
}) {
    const [config, setConfig] = useState<RelayChainConfig>({name: '', node1: '', node2: '', targetGroups: []});

    const set = (key: 'name' | 'node1' | 'node2', value: string) => {
        setConfig((prev) => ({...prev, [key]: value}));
    };

    const toggleTargetGroup = (groupName: string) => {
        setConfig((prev) => {
            const current = prev.targetGroups || [];
            const next = current.includes(groupName)
                ? current.filter((item) => item !== groupName)
                : [...current, groupName];
            return {...prev, targetGroups: next};
        });
    };

    const entryCandidates = useMemo(() => {
        const seen = new Set<string>();
        const list: string[] = [];
        for (const name of [...proxyNames, ...groupNames]) {
            if (!name || name === config.node2 || seen.has(name)) continue;
            seen.add(name);
            list.push(name);
        }
        return list;
    }, [config.node2, groupNames, proxyNames]);

    const filteredNode2 = proxyNames.filter((n) => n !== config.node1);
    const selectedGroups = config.targetGroups || [];

    return (
        <div className="modalBackdrop">
            <div className="modal">
                <div className="panelHead">
                    <div>
                        <h2>{t('createChain')}</h2>
                        <span>{t('chainName')}</span>
                    </div>
                    <button className="iconButton" onClick={onClose}><X size={18}/></button>
                </div>
                <div className="chainForm">
                    <label className="field">
                        {t('chainName')}
                        <input type="text" value={config.name} onChange={(e) => set('name', e.target.value)} placeholder="MyChain"/>
                    </label>
                    <label className="field">
                        {t('firstNode')}
                        <select className="selectControl wideSelect" value={config.node1} onChange={(e) => set('node1', e.target.value)}>
                            <option value="">-- {t('firstNode')} --</option>
                            {entryCandidates.map((name) => <option key={name} value={name}>{name}</option>)}
                        </select>
                    </label>
                    <label className="field">
                        {t('secondNode')}
                        <select className="selectControl wideSelect" value={config.node2} onChange={(e) => set('node2', e.target.value)}>
                            <option value="">-- {t('secondNode')} --</option>
                            {filteredNode2.map((name) => <option key={name} value={name}>{name}</option>)}
                        </select>
                    </label>
                    {groupNames.length > 0 && (
                        <div className="field">
                            <span>{t('targetGroups')}</span>
                            <small className="hintText">{t('targetGroupsHint')}</small>
                            <div className="groupCheckGrid">
                                {groupNames.map((groupName) => {
                                    const checked = selectedGroups.includes(groupName);
                                    return (
                                        <button
                                            type="button"
                                            key={groupName}
                                            className={checked ? 'groupCheckItem checked' : 'groupCheckItem'}
                                            onClick={() => toggleTargetGroup(groupName)}
                                        >
                                            <span>{groupName}</span>
                                            {checked && <Check size={14}/>}
                                        </button>
                                    );
                                })}
                            </div>
                        </div>
                    )}
                </div>
                <div className="modalActions">
                    <button onClick={onClose}>{t('cancel')}</button>
                    <button className="primary" onClick={() => onSave(config)} disabled={!config.name.trim() || !config.node1 || !config.node2}>
                        <Link size={17}/>{t('createChain')}
                    </button>
                </div>
            </div>
        </div>
    );
}
