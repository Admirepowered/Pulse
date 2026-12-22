import {Check, FolderPlus, Link, LoaderCircle, Plus, TimerReset, Trash2, X} from 'lucide-react';
import {useState} from 'react';
import {SearchBox, StatusPill} from '../components/common';
import type {Translator} from '../i18n';
import type {ProxyGroup} from '../types';

export function ProxiesPage({
    groups,
    query,
    t,
    testingGroup,
    groupStatus,
    onQueryChange,
    onSelect,
    onTestGroup,
    onTestNode,
    onAddNode,
    onCreateChain,
    onRemoveNode,
    onManageGroupNodes,
    onManageNodeGroups,
    onRemoveFromGroup,
    customNodeNames,
}: {
    groups: ProxyGroup[];
    query: string;
    t: Translator;
    testingGroup: string;
    groupStatus: Record<string, 'running' | 'done' | 'failed'>;
    onQueryChange: (value: string) => void;
    onSelect: (group: string, node: string) => void;
    onTestGroup: (group: string) => void;
    onTestNode: (group: string, node: string) => void;
    onAddNode?: () => void;
    onCreateChain?: () => void;
    onRemoveNode?: (group: string, node: string) => void;
    onManageGroupNodes?: (groupName: string) => void;
    onManageNodeGroups?: (nodeName: string) => void;
    onRemoveFromGroup?: (groupName: string, nodeName: string) => void;
    customNodeNames?: string[];
}) {
    const [menu, setMenu] = useState<{ x: number; y: number; group: string; node: string } | null>(null);
    const customSet = new Set(customNodeNames || []);
    const hasAssignableCustom = (customNodeNames || []).length > 0;
    const isOwnChainGroup = (group: ProxyGroup) =>
        group.nodes.length === 1 && group.nodes[0].name === `${group.name}-chain` && customSet.has(group.nodes[0].name);

    return (
        <section className="stack proxyPage" onClick={() => setMenu(null)}>
            <div className="proxyActions">
                <SearchBox value={query} onChange={onQueryChange} placeholder={t('searchProxy')}/>
                <div className="proxyActionButtons">
                    {onAddNode && (
                        <button className="primary small" onClick={onAddNode}>
                            <Plus size={16}/>{t('addNode')}
                        </button>
                    )}
                    {onCreateChain && (
                        <button className="primary small" onClick={onCreateChain}>
                            <Link size={16}/>{t('createChain')}
                        </button>
                    )}
                </div>
            </div>
            {groups.map((group) => {
                const status = groupStatus[group.name];
                const canAddToGroup = Boolean(onManageGroupNodes) && hasAssignableCustom && group.name !== 'Custom' && !isOwnChainGroup(group);
                return (
                    <details className="panel proxyGroup" key={group.name}>
                        <summary className="proxyGroupHead">
                            <span className="summaryChevron" aria-hidden="true"/>
                            <div className="proxyGroupTitle">
                                <h2>{group.name}</h2>
                                <span>{group.type} · {group.now || t('notSelected')}</span>
                            </div>
                            <StatusPill ok={Boolean(group.now)} label={`${group.nodes.length} ${t('nodes')}`}/>
                            {status && (
                                <span
                                    className={`inlineStatus ${status}`}
                                    title={status === 'running' ? t('testingDelay') : status === 'done' ? t('delayTested') : '失败'}
                                >
                                    {status === 'running' && <LoaderCircle size={14}/>}
                                    {status === 'done' && <Check size={14}/>}
                                    {status === 'failed' && <X size={14}/>}
                                </span>
                            )}
                            {canAddToGroup && (
                                <button
                                    className="iconButton proxyTestButton"
                                    title={t('manageGroupNodes')}
                                    onClick={(event) => {
                                        event.preventDefault();
                                        event.stopPropagation();
                                        onManageGroupNodes?.(group.name);
                                    }}
                                >
                                    <FolderPlus size={16}/>
                                </button>
                            )}
                            <button
                                className="iconButton proxyTestButton"
                                title={testingGroup === group.name ? t('testingDelay') : t('testDelay')}
                                disabled={testingGroup === group.name}
                                onClick={(event) => {
                                    event.preventDefault();
                                    event.stopPropagation();
                                    onTestGroup(group.name);
                                }}
                            >
                                <TimerReset size={17}/>
                            </button>
                        </summary>
                        <div className="nodeGrid">
                            {group.nodes.map((node) => (
                                <button
                                    className={node.name === group.now ? 'node selected' : 'node'}
                                    key={`${group.name}-${node.name}`}
                                    onClick={() => onSelect(group.name, node.name)}
                                    onContextMenu={(event) => {
                                        event.preventDefault();
                                        setMenu({x: event.clientX, y: event.clientY, group: group.name, node: node.name});
                                    }}
                                >
                                    <span>{node.name}</span>
                                    <small>{node.type || 'proxy'} · {node.delay >= 0 ? `${node.delay}ms` : t('pending')}</small>
                                    {node.name === group.now && <Check size={16}/>}
                                </button>
                            ))}
                        </div>
                    </details>
                );
            })}
            {menu && (
                <div className="contextMenu" style={{left: menu.x, top: menu.y}} onClick={(event) => event.stopPropagation()}>
                    <button onClick={() => {
                        onTestNode(menu.group, menu.node);
                        setMenu(null);
                    }}>
                        <TimerReset size={15}/>{t('testNode')}
                    </button>
                    {onManageNodeGroups && customSet.has(menu.node) && (
                        <button onClick={() => {
                            onManageNodeGroups(menu.node);
                            setMenu(null);
                        }}>
                            <FolderPlus size={15}/>{t('addToGroup')}
                        </button>
                    )}
                    {onRemoveFromGroup && customSet.has(menu.node) && menu.group !== 'Custom' && menu.node !== `${menu.group}-chain` && (
                        <button onClick={() => {
                            onRemoveFromGroup(menu.group, menu.node);
                            setMenu(null);
                        }}>
                            <X size={15}/>{t('removeFromGroup')}
                        </button>
                    )}
                    {onRemoveNode && (!customNodeNames || customSet.has(menu.node)) && (
                        <button onClick={() => {
                            onRemoveNode(menu.group, menu.node);
                            setMenu(null);
                        }}>
                            <Trash2 size={15}/>{t('removeNode')}
                        </button>
                    )}
                </div>
            )}
        </section>
    );
}
