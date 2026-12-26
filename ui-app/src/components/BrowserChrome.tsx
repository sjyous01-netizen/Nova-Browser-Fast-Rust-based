import { useRef, useEffect } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Bookmark,
  Check,
  ChevronDown,
  Cloud,
  Code2,
  Download,
  Globe,
  Home,
  Mic,
  MoreHorizontal,
  PanelLeft,
  Plus,
  RotateCw,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Sparkles,
  Star,
  TrendingUp,
  UserCircle2,
  X,
} from 'lucide-react';
import { BrowserTab, REGIONS, TabId, WORKSPACE_PROFILES } from '../data/novaData';
import { NovaApertureLogo } from './NovaLogo';

interface BrowserChromeProps {
  tabs: BrowserTab[];
  activeTabId: TabId;
  onSelectTab: (id: TabId) => void;
  onCloseTab: (id: TabId) => void;
  onNewTab: () => void;
  searchQuery: string;
  onSearchChange: (value: string) => void;
  onSearchSubmit: () => void;
  sidebarOpen: boolean;
  onToggleSidebar: () => void;
  workspaceId: string;
  onChangeWorkspace: (id: string) => void;
  regionCode: string;
  onChangeRegion: (code: string) => void;
  shieldStrict: boolean;
  onToggleShieldPopover: () => void;
  onToggleDownloadsPopover: () => void;
  onOpenSettings: () => void;
  onReload: () => void;
  isReloading: boolean;
  canGoBack: boolean;
  canGoForward: boolean;
  onGoBack: () => void;
  onGoForward: () => void;
  onGoHome: () => void;
  isCurrentBookmarked: boolean;
  onTogglePageBookmark: () => void;
  activePopover: 'workspace' | 'region' | 'shield' | 'downloads' | 'more' | 'vault' | null;
  setActivePopover: (
    val: 'workspace' | 'region' | 'shield' | 'downloads' | 'more' | 'vault' | null
  ) => void;
  onOpenCommandPalette: () => void;
  onVoiceSearch: () => void;
  isListening: boolean;
  blockedCount: number;
  onToggleShieldMode: () => void;
  bookmarkedCount: number;
}

export function BrowserChrome({
  tabs,
  activeTabId,
  onSelectTab,
  onCloseTab,
  onNewTab,
  searchQuery,
  onSearchChange,
  onSearchSubmit,
  sidebarOpen,
  onToggleSidebar,
  workspaceId,
  onChangeWorkspace,
  regionCode,
  onChangeRegion,
  shieldStrict,
  onToggleShieldPopover,
  onToggleDownloadsPopover,
  onOpenSettings,
  onReload,
  isReloading,
  canGoBack,
  canGoForward,
  onGoBack,
  onGoForward,
  onGoHome,
  isCurrentBookmarked,
  onTogglePageBookmark,
  activePopover,
  setActivePopover,
  onOpenCommandPalette,
  onVoiceSearch,
  isListening,
  blockedCount,
  onToggleShieldMode,
  bookmarkedCount,
}: BrowserChromeProps) {
  const searchInputRef = useRef<HTMLInputElement>(null);
  const activeTab = tabs.find((t) => t.id === activeTabId) ?? tabs[0];
  const currentWorkspace =
    WORKSPACE_PROFILES.find((w) => w.id === workspaceId) ?? WORKSPACE_PROFILES[0];
  const currentRegion = REGIONS.find((r) => r.code === regionCode) ?? REGIONS[0];

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const renderTabIcon = (icon: BrowserTab['icon'], isActive: boolean) => {
    const cls = `w-3.5 h-3.5 shrink-0 ${isActive ? 'text-emerald-400' : 'text-slate-400'}`;
    switch (icon) {
      case 'globe':
        return <Globe className={cls} />;
      case 'chart':
        return <TrendingUp className={cls} />;
      case 'cloud':
        return <Cloud className={cls} />;
      case 'code':
        return <Code2 className={cls} />;
      case 'sparkles':
        return <Sparkles className={cls} />;
      default:
        return <Globe className={cls} />;
    }
  };

  return (
    <header className="bg-[#0b0d0f] border-b border-[#1c2024] select-none">
      {/* Row 1: macOS Traffic Lights + Nova Browser Window Tab */}
      <div className="flex items-end gap-4 px-4 pt-2.5 bg-[#090b0d] border-b border-[#171b1f]">
        <div className="flex items-center gap-2 pb-2.5 shrink-0">
          <button
            type="button"
            onClick={onGoHome}
            title="Reset to Nova Home"
            aria-label="Reset window"
            className="w-3 h-3 rounded-full bg-[#ff5f56] hover:brightness-110 transition cursor-pointer"
          />
          <button
            type="button"
            onClick={onToggleSidebar}
            title="Toggle Sidebar"
            aria-label="Minimize sidebar"
            className="w-3 h-3 rounded-full bg-[#ffbd2e] hover:brightness-110 transition cursor-pointer"
          />
          <button
            type="button"
            onClick={onOpenCommandPalette}
            title="Quick Command Palette"
            aria-label="Expand command view"
            className="w-3 h-3 rounded-full bg-[#27c93f] hover:brightness-110 transition cursor-pointer"
          />
        </div>

        <div className="flex items-center gap-2 px-3.5 py-1.5 rounded-t-lg bg-[#111518] border-t border-x border-[#22272c] -mb-px">
          <NovaApertureLogo className="w-4 h-4 shrink-0" />
          <span className="text-[12.5px] font-medium text-slate-200 tracking-tight whitespace-nowrap">
            Nova Browser
          </span>
        </div>
      </div>

      {/* Row 2: Workspace & Tab Strip */}
      <div className="flex items-center justify-between gap-2 px-3 py-2 bg-[#0d1012] border-b border-[#191d21] overflow-x-auto">
        <div className="flex items-center gap-2 min-w-0">
          {/* Sidebar Toggle */}
          <button
            type="button"
            onClick={onToggleSidebar}
            title="Toggle Bookmarks & Workspace Sidebar"
            aria-label="Toggle sidebar"
            className={`p-1.5 rounded-md border transition-colors shrink-0 cursor-pointer ${
              sidebarOpen
                ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                : 'bg-[#121619] border-transparent text-slate-400 hover:text-slate-200 hover:border-[#252a30]'
            }`}
          >
            <PanelLeft className="w-4 h-4" />
          </button>

          {/* Secure Workspace Alpha Pill Selector */}
          <div className="relative shrink-0">
            <button
              type="button"
              onClick={() =>
                setActivePopover(activePopover === 'workspace' ? null : 'workspace')
              }
              className="flex items-center gap-2.5 pl-2 pr-3 py-1 rounded-lg bg-[#13171a] border border-[#24292f] hover:border-[#323941] transition-colors cursor-pointer"
            >
              <UserCircle2 className="w-5 h-5 text-slate-400 shrink-0" />
              <div className="text-left leading-tight">
                <div className="text-[11px] font-medium text-slate-200 whitespace-nowrap">
                  Secure Workspace
                </div>
                <div className="text-[10px] text-slate-400 whitespace-nowrap">
                  {currentWorkspace.label}
                </div>
              </div>
              <span
                className="w-2 h-2 rounded-full bg-emerald-400 shrink-0"
                aria-hidden="true"
              />
            </button>

            {activePopover === 'workspace' && (
              <div className="absolute left-0 top-full mt-1.5 w-64 rounded-xl bg-[#121619] border border-[#262c32] shadow-2xl p-1.5 z-50">
                <div className="px-2.5 py-1.5 text-[11px] font-medium text-slate-400">
                  Switch Isolated Profile
                </div>
                {WORKSPACE_PROFILES.map((profile) => (
                  <button
                    key={profile.id}
                    type="button"
                    onClick={() => {
                      onChangeWorkspace(profile.id);
                      setActivePopover(null);
                    }}
                    className="w-full flex items-start justify-between gap-2 px-2.5 py-2 rounded-lg text-left hover:bg-[#1a2025] transition-colors cursor-pointer"
                  >
                    <div>
                      <div className="text-xs font-medium text-slate-200">{profile.label}</div>
                      <div className="text-[11px] text-slate-400">{profile.desc}</div>
                    </div>
                    {workspaceId === profile.id && (
                      <Check className="w-3.5 h-3.5 text-emerald-400 mt-0.5 shrink-0" />
                    )}
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="h-5 w-px bg-[#21262b] mx-0.5 shrink-0" aria-hidden="true" />

          {/* Quick Action Buttons: Globe, Shield, AI */}
          <div className="flex items-center gap-1 shrink-0">
            <button
              type="button"
              onClick={() => onSelectTab('discover')}
              title="Discover & Feeds"
              aria-label="Open Discover"
              className={`p-1.5 rounded-md border transition-colors cursor-pointer ${
                activeTabId === 'discover'
                  ? 'bg-[#171c20] border-[#282f36] text-slate-200'
                  : 'bg-[#121518] border-[#1f2429] text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={onToggleShieldPopover}
              title="Privacy Shield Controls"
              aria-label="Privacy Shield"
              className="p-1.5 rounded-md bg-[#121518] border border-[#1f2429] text-slate-400 hover:text-emerald-300 hover:border-emerald-500/30 transition-colors cursor-pointer"
            >
              <Shield className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => onSelectTab('ai')}
              title="AI Laboratory"
              className={`px-2 py-1 rounded-md border text-[11px] font-semibold tracking-wide transition-colors cursor-pointer whitespace-nowrap ${
                activeTabId === 'ai'
                  ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                  : 'bg-[#121518] border-[#1f2429] text-slate-300 hover:border-[#2d343b]'
              }`}
            >
              AI
            </button>
          </div>

          {/* Browser Tabs */}
          <nav className="flex items-center gap-1.5 ml-1" aria-label="Browser tabs">
            {tabs.map((tab) => {
              const isActive = tab.id === activeTabId;
              return (
                <div
                  key={tab.id}
                  className={`group flex items-center gap-2 rounded-lg border text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'bg-[#0d221c] border-emerald-500/45 text-emerald-50 shadow-[inset_0_1px_0_rgba(52,211,153,0.12)]'
                      : 'bg-[#121518] border-[#1e2328] text-slate-400 hover:text-slate-200 hover:border-[#2a3037]'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => onSelectTab(tab.id)}
                    className="flex items-center gap-2 pl-2.5 py-1.5 pr-1.5 cursor-pointer whitespace-nowrap"
                  >
                    {renderTabIcon(tab.icon, isActive)}
                    <span>{tab.title}</span>
                  </button>
                  {tab.closable && tabs.length > 1 && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        onCloseTab(tab.id);
                      }}
                      aria-label={`Close ${tab.title}`}
                      className={`mr-1.5 p-0.5 rounded hover:bg-white/10 transition-colors cursor-pointer ${
                        isActive
                          ? 'text-slate-300 hover:text-white'
                          : 'text-slate-500 opacity-0 group-hover:opacity-100 hover:text-slate-200'
                      }`}
                    >
                      <X className="w-3 h-3" />
                    </button>
                  )}
                </div>
              );
            })}

            <button
              type="button"
              onClick={onNewTab}
              title="Open New Tab"
              aria-label="New Tab"
              className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-[#171b1f] transition-colors shrink-0 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
            </button>
          </nav>
        </div>

        {/* Right Vault / Profile Switcher */}
        <div className="relative shrink-0">
          <button
            type="button"
            onClick={() => setActivePopover(activePopover === 'vault' ? null : 'vault')}
            aria-label="Browser Vault Menu"
            className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#121619] border border-[#22272d] text-slate-400 hover:text-slate-200 hover:border-[#30373f] transition-colors cursor-pointer"
          >
            <Settings className="w-3.5 h-3.5" />
            <ChevronDown className="w-3 h-3" />
          </button>

          {activePopover === 'vault' && (
            <div className="absolute right-0 top-full mt-1.5 w-56 rounded-xl bg-[#121619] border border-[#262c32] shadow-2xl p-2 z-50 text-xs">
              <div className="px-2 py-1.5 text-slate-400 text-[11px]">Session Summary</div>
              <div className="flex items-center justify-between px-2 py-1.5 text-slate-200">
                <span>Saved Bookmarks</span>
                <span className="font-mono tabular-nums text-emerald-400">{bookmarkedCount}</span>
              </div>
              <div className="flex items-center justify-between px-2 py-1.5 text-slate-200">
                <span>Trackers Blocked</span>
                <span className="font-mono tabular-nums text-emerald-400">{blockedCount}</span>
              </div>
              <button
                type="button"
                onClick={() => {
                  setActivePopover(null);
                  onToggleSidebar();
                }}
                className="mt-1 w-full text-left px-2 py-1.5 rounded-lg text-slate-300 hover:bg-[#1b2025] transition-colors cursor-pointer"
              >
                Open Reading List
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Row 3: Navigation Controls + Shield Status + Omnibox + Downloads */}
      <div className="flex flex-wrap lg:flex-nowrap items-center gap-2.5 px-3.5 py-2 bg-[#0b0e10]">
        {/* History Controls */}
        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            onClick={onGoBack}
            disabled={!canGoBack}
            aria-label="Back"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#161a1e] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={onGoForward}
            disabled={!canGoForward}
            aria-label="Forward"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#161a1e] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
          >
            <ArrowRight className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={onReload}
            aria-label="Reload page"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#161a1e] transition-colors cursor-pointer"
          >
            <RotateCw
              className={`w-3.5 h-3.5 transition-transform duration-300 ${
                isReloading ? 'animate-spin text-emerald-400' : ''
              }`}
            />
          </button>
          <button
            type="button"
            onClick={onGoHome}
            aria-label="Home"
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-[#161a1e] transition-colors cursor-pointer"
          >
            <Home className="w-4 h-4" />
          </button>
        </div>

        {/* STRICT SHIELD · ACTIVE Button */}
        <div className="relative shrink-0">
          <button
            type="button"
            onClick={onToggleShieldPopover}
            className={`flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-[11px] font-semibold tracking-wider transition-colors whitespace-nowrap cursor-pointer ${
              shieldStrict
                ? 'bg-[#0b1f18] border-emerald-500/45 text-emerald-400 hover:border-emerald-400/70'
                : 'bg-[#171a1d] border-[#2b3138] text-slate-300 hover:border-slate-500'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
            <span>{shieldStrict ? 'STRICT SHIELD · ACTIVE' : 'STANDARD SHIELD'}</span>
          </button>

          {activePopover === 'shield' && (
            <div className="absolute left-0 top-full mt-1.5 w-72 rounded-xl bg-[#121619] border border-[#262c32] shadow-2xl p-3.5 z-50">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-semibold text-slate-100">Nova Privacy Shield</span>
                <span className="text-[11px] font-mono tabular-nums text-emerald-400">
                  {blockedCount} blocked
                </span>
              </div>
              <p className="text-[11.5px] text-slate-400 leading-relaxed mb-3">
                Cross-site trackers, fingerprinting scripts, and third-party beacons are sandboxed locally.
              </p>
              <button
                type="button"
                onClick={onToggleShieldMode}
                className="w-full py-1.5 px-3 rounded-lg bg-[#192024] hover:bg-[#20292e] border border-[#2b333a] text-xs font-medium text-slate-200 transition-colors cursor-pointer"
              >
                {shieldStrict ? 'Switch to Standard Protection' : 'Enable Strict Shield'}
              </button>
            </div>
          )}
        </div>

        {/* Omnibox Search / URL Bar */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            onSearchSubmit();
          }}
          className="flex-1 min-w-[260px] flex items-center gap-2 px-3 py-1.5 rounded-lg bg-[#111417] border border-[#23282e] focus-within:border-emerald-500/50 transition-colors"
        >
          <Search className="w-3.5 h-3.5 text-slate-400 shrink-0" />
          <input
            ref={searchInputRef}
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search the web securely or enter URL..."
            aria-label="Search the web securely or enter URL"
            className="flex-1 min-w-0 bg-transparent text-[12.5px] text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />

          {searchQuery && (
            <button
              type="button"
              onClick={() => onSearchChange('')}
              aria-label="Clear search"
              className="p-0.5 rounded text-slate-400 hover:text-slate-200 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}

          <span className="hidden sm:inline text-[#2b3138]" aria-hidden="true">
            |
          </span>

          <span className="hidden sm:inline font-mono text-[11.5px] text-slate-400 whitespace-nowrap shrink-0">
            {activeTab?.url ?? 'nova://newtab'}
          </span>

          {/* Region Picker */}
          <div className="relative hidden md:block shrink-0">
            <button
              type="button"
              onClick={() => setActivePopover(activePopover === 'region' ? null : 'region')}
              className="flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-[#171c20] border border-[#262c33] text-[11px] text-slate-300 hover:text-white hover:border-[#343c45] transition-colors whitespace-nowrap cursor-pointer"
            >
              <Globe className="w-3 h-3 text-sky-400 shrink-0" />
              <span>{currentRegion.label}</span>
            </button>

            {activePopover === 'region' && (
              <div className="absolute right-0 top-full mt-2 w-48 rounded-xl bg-[#121619] border border-[#262c32] shadow-2xl p-1.5 z-50">
                {REGIONS.map((r) => (
                  <button
                    key={r.code}
                    type="button"
                    onClick={() => {
                      onChangeRegion(r.code);
                      setActivePopover(null);
                    }}
                    className="w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs text-slate-200 hover:bg-[#1a2025] cursor-pointer"
                  >
                    <span>{r.label}</span>
                    {regionCode === r.code && <Check className="w-3.5 h-3.5 text-emerald-400" />}
                  </button>
                ))}
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={onVoiceSearch}
            title="Voice Search Filter"
            aria-label="Voice search"
            className={`p-1 rounded transition-colors shrink-0 cursor-pointer ${
              isListening
                ? 'text-emerald-400 bg-emerald-500/15'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Mic className="w-3.5 h-3.5" />
          </button>

          <button
            type="button"
            onClick={onOpenCommandPalette}
            title="Command Palette (Ctrl/Cmd + K)"
            className="hidden sm:inline-flex items-center px-1.5 py-0.5 rounded bg-[#181c20] border border-[#282e35] font-mono text-[10.5px] text-slate-400 hover:text-slate-200 transition-colors shrink-0 cursor-pointer"
          >
            ⌘ K
          </button>

          <button
            type="button"
            onClick={onTogglePageBookmark}
            title={isCurrentBookmarked ? 'Remove Page Bookmark' : 'Bookmark Current Tab'}
            aria-label="Bookmark current page"
            className="p-1 rounded text-slate-400 hover:text-amber-300 transition-colors shrink-0 cursor-pointer"
          >
            <Star
              className={`w-3.5 h-3.5 ${
                isCurrentBookmarked ? 'fill-amber-400 text-amber-400' : ''
              }`}
            />
          </button>
        </form>

        {/* Right Utility Controls: Downloads, Settings, More */}
        <div className="flex items-center gap-1.5 shrink-0">
          <div className="relative">
            <button
              type="button"
              onClick={onToggleDownloadsPopover}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#121619] border border-[#23282e] hover:border-[#323941] text-[12px] font-medium text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-400" />
              <span>Downloads</span>
            </button>

            {activePopover === 'downloads' && (
              <div className="absolute right-0 top-full mt-1.5 w-72 rounded-xl bg-[#121619] border border-[#262c32] shadow-2xl p-3 z-50">
                <div className="flex items-center justify-between mb-2">
                  <span className="text-xs font-semibold text-slate-100">Recent Downloads</span>
                  <span className="text-[11px] text-slate-400">Verified</span>
                </div>
                <div className="space-y-2 text-xs">
                  <div className="flex items-center justify-between p-2 rounded-lg bg-[#161b1f] border border-[#22282f]">
                    <div className="min-w-0">
                      <div className="text-slate-200 truncate font-medium">
                        lunar-telemetry-brief.pdf
                      </div>
                      <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                        2.4 MB · Completed
                      </div>
                    </div>
                    <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  </div>
                  <div className="flex items-center justify-between p-2 rounded-lg bg-[#161b1f] border border-[#22282f]">
                    <div className="min-w-0">
                      <div className="text-slate-200 truncate font-medium">
                        pqc-spec-v2.json
                      </div>
                      <div className="text-[11px] text-slate-400 font-mono tabular-nums">
                        418 KB · Completed
                      </div>
                    </div>
                    <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  </div>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={onOpenSettings}
            title="Browser Settings"
            aria-label="Settings"
            className="p-2 rounded-lg bg-[#121619] border border-[#23282e] hover:border-[#323941] text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
          >
            <Settings className="w-3.5 h-3.5" />
          </button>

          <div className="relative">
            <button
              type="button"
              onClick={() => setActivePopover(activePopover === 'more' ? null : 'more')}
              title="More Options"
              aria-label="More options"
              className="p-2 rounded-lg bg-[#121619] border border-[#23282e] hover:border-[#323941] text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
            >
              <MoreHorizontal className="w-3.5 h-3.5" />
            </button>

            {activePopover === 'more' && (
              <div className="absolute right-0 top-full mt-1.5 w-48 rounded-xl bg-[#121619] border border-[#262c32] shadow-2xl p-1.5 z-50 text-xs">
                <button
                  type="button"
                  onClick={() => {
                    onNewTab();
                    setActivePopover(null);
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-slate-200 hover:bg-[#1a2025] cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5 text-slate-400" />
                  <span>New Private Tab</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onToggleSidebar();
                    setActivePopover(null);
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-slate-200 hover:bg-[#1a2025] cursor-pointer"
                >
                  <Bookmark className="w-3.5 h-3.5 text-slate-400" />
                  <span>Saved Bookmarks</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onSelectTab('dev');
                    setActivePopover(null);
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-slate-200 hover:bg-[#1a2025] cursor-pointer"
                >
                  <Code2 className="w-3.5 h-3.5 text-slate-400" />
                  <span>Developer Console</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </div>
    </header>
  );
}
