import {ArrowDown, Check, Copy, ExternalLink, Pause, Play, Search, Trash2, X} from 'lucide-react';
import {useEffect, useMemo, useRef, useState} from 'react';
import {formatClock} from '../components/common';
import type {LogLine} from '../types';

const levelFilters = [
    {id: 'all', label: '全部'},
    {id: 'info', label: 'Info'},
    {id: 'warn', label: 'Warn'},
    {id: 'error', label: 'Error'},
    {id: 'debug', label: 'Debug'},
] as const;

type LevelFilter = (typeof levelFilters)[number]['id'];

function normalizeLevel(level: string): string {
    const lower = (level || 'info').toLowerCase();
    if (lower === 'warning') return 'warn';
    return lower;
}

export function LogsPage({
    logs,
    serviceLogUrl,
    onOpenUrl,
    onClear,
}: {
    logs: LogLine[];
    serviceLogUrl?: string;
    onOpenUrl?: (url: string) => void;
    onClear?: () => void;
}) {
    const [levelFilter, setLevelFilter] = useState<LevelFilter>('all');
    const [query, setQuery] = useState('');
    const [copied, setCopied] = useState(false);
    const [paused, setPaused] = useState(false);
    const [frozenLogs, setFrozenLogs] = useState<LogLine[] | null>(null);
    const [autoScroll, setAutoScroll] = useState(true);
    const listRef = useRef<HTMLDivElement | null>(null);

    const activeSource = paused && frozenLogs ? frozenLogs : logs;

    const filteredLogs = useMemo(() => {
        const keyword = query.trim().toLowerCase();
        return activeSource.filter((line) => {
            if (levelFilter !== 'all' && normalizeLevel(line.level) !== levelFilter) {
                return false;
            }
            if (keyword && !line.message.toLowerCase().includes(keyword) && !line.level.toLowerCase().includes(keyword)) {
                return false;
            }
            return true;
        });
    }, [activeSource, levelFilter, query]);

    useEffect(() => {
        if (!autoScroll || paused) return;
        const el = listRef.current;
        if (el) {
            el.scrollTop = el.scrollHeight;
        }
    }, [filteredLogs.length, autoScroll, paused]);

    const handleScroll = () => {
        const el = listRef.current;
        if (!el) return;
        const distanceToBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
        setAutoScroll(distanceToBottom < 36);
    };

    const scrollToBottom = () => {
        setAutoScroll(true);
        if (paused) {
            setPaused(false);
            setFrozenLogs(null);
        }
        requestAnimationFrame(() => {
            const el = listRef.current;
            if (el) {
                el.scrollTop = el.scrollHeight;
            }
        });
    };

    const togglePause = () => {
        if (paused) {
            setPaused(false);
            setFrozenLogs(null);
        } else {
            setFrozenLogs(logs);
            setPaused(true);
        }
    };

    const handleClear = () => {
        setFrozenLogs(paused ? [] : null);
        onClear?.();
    };

    const displayUrl = serviceLogUrl ? serviceLogUrl.replace(/([?&])token=[^&]*/g, '$1').replace(/[?&]$/, '') : '';

    const copyUrl = async () => {
        if (!serviceLogUrl) return;
        try {
            await navigator.clipboard.writeText(serviceLogUrl);
            setCopied(true);
            setTimeout(() => setCopied(false), 1600);
        } catch {
            // ignore clipboard errors
        }
    };

    return (
        <article className="panel logs logsShell">
            <div className="logsTopBar">
                <div className="logsTitleGroup">
                    <h2>实时日志</h2>
                    <div className="logLevelTabs" role="tablist" aria-label="日志级别筛选">
                        {levelFilters.map((item) => (
                            <button
                                key={item.id}
                                type="button"
                                role="tab"
                                aria-selected={levelFilter === item.id}
                                className={`logLevelChip ${item.id} ${levelFilter === item.id ? 'active' : ''}`}
                                onClick={() => setLevelFilter(item.id)}
                            >
                                {item.label}
                            </button>
                        ))}
                    </div>
                </div>
                <div className="logsHeaderRight">
                    <div className="logSearchBox">
                        <Search size={14}/>
                        <input
                            type="text"
                            value={query}
                            onChange={(e) => setQuery(e.target.value)}
                            placeholder="筛选域名 / 进程 / 节点..."
                        />
                        {query && (
                            <button
                                type="button"
                                className="logSearchClear"
                                onClick={() => setQuery('')}
                                aria-label="清空搜索"
                            >
                                <X size={13}/>
                            </button>
                        )}
                    </div>
                    <div className="logStreamControls">
                        <button
                            type="button"
                            className={`serviceLogBtn ${paused ? 'warn' : 'live'}`}
                            onClick={togglePause}
                            title={paused ? '恢复实时日志流' : '暂停刷新便于查看'}
                        >
                            {paused ? <Play size={12}/> : <Pause size={12}/>}
                            <span>{paused ? '继续流' : '实时流'}</span>
                        </button>
                        {onClear && (
                            <button
                                type="button"
                                className="serviceLogBtn"
                                onClick={handleClear}
                                title="清空当前日志显示"
                            >
                                <Trash2 size={12}/>
                                <span>清空</span>
                            </button>
                        )}
                        <span className="logCountPill">{filteredLogs.length} 条</span>
                    </div>
                </div>
            </div>

            {serviceLogUrl && (
                <div className="serviceLogBar">
                    <div className="serviceLogMeta">
                        <span className="serviceLogTag">
                            <i className="serviceLogDot"/>
                            HTTP 流式日志
                        </span>
                        <code className="serviceLogEndpoint" title={displayUrl}>{displayUrl}</code>
                    </div>
                    <div className="serviceLogActions">
                        <button type="button" className="serviceLogBtn" onClick={copyUrl}>
                            {copied ? <Check size={13}/> : <Copy size={13}/>}
                            <span>{copied ? '已复制' : '复制地址'}</span>
                        </button>
                        {onOpenUrl && (
                            <button type="button" className="serviceLogBtn primary" onClick={() => onOpenUrl(serviceLogUrl)}>
                                <ExternalLink size={13}/>
                                <span>浏览器打开</span>
                            </button>
                        )}
                    </div>
                </div>
            )}

            <div className="logListWrap">
                <div className="logList" ref={listRef} onScroll={handleScroll}>
                    {filteredLogs.length === 0 ? (
                        <div className="logEmptyState">暂无匹配的日志记录</div>
                    ) : (
                        filteredLogs.map((line, index) => {
                            const norm = normalizeLevel(line.level);
                            return (
                                <div className={`logLine ${norm}`} key={`${line.time}-${index}`}>
                                    <span className="logTime">{formatClock(line.time)}</span>
                                    <span className={`logBadge ${norm}`}>{norm.toUpperCase()}</span>
                                    <p className="logMessage">{line.message}</p>
                                </div>
                            );
                        })
                    )}
                </div>
                {(!autoScroll || paused) && filteredLogs.length > 0 && (
                    <button type="button" className="logJumpBottomBtn" onClick={scrollToBottom}>
                        <ArrowDown size={13}/>
                        <span>{paused ? '恢复实时流并跳到最新' : '跳到最新'}</span>
                    </button>
                )}
            </div>
        </article>
    );
}
