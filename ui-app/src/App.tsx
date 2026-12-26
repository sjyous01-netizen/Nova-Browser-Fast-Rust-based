import { useEffect, useState } from 'react';
import {
  BrowserTab,
  CategoryName,
  INITIAL_TABS,
  NewsArticle,
  TabId,
  TrendingTopic,
} from './data/novaData';
import { BrowserChrome } from './components/BrowserChrome';
import { DiscoverFeed } from './components/DiscoverFeed';
import {
  AiLaboratoryView,
  CloudStorageView,
  DevWorkspaceView,
  DexMarketsView,
  NewTabView,
} from './components/SecondaryViews';
import {
  CommandPaletteModal,
  ReaderModal,
  SettingsModal,
  SidebarDrawer,
} from './components/Overlays';

const BOOKMARKS_KEY = 'nova-browser-bookmarks-v1';

export default function App() {
  const [tabs, setTabs] = useState<BrowserTab[]>(INITIAL_TABS);
  const [history, setHistory] = useState<TabId[]>(['discover']);
  const [historyIndex, setHistoryIndex] = useState(0);

  const activeTabId = history[historyIndex] ?? tabs[0]?.id ?? 'discover';

  const [selectedCategory, setSelectedCategory] = useState<CategoryName>('Top News');
  const [searchQuery, setSearchQuery] = useState('');
  const [pageUrl, setPageUrl] = useState('');
  const [pageError, setPageError] = useState('');
  const [activeTrendingId, setActiveTrendingId] = useState<string | null>(null);

  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [workspaceId, setWorkspaceId] = useState('alpha');
  const [regionCode, setRegionCode] = useState('IN');
  const [shieldStrict, setShieldStrict] = useState(true);
  const [blockedCount, setBlockedCount] = useState(148);
  const [isReloading, setIsReloading] = useState(false);
  const [isListening, setIsListening] = useState(false);

  const [activePopover, setActivePopover] = useState<
    'workspace' | 'region' | 'shield' | 'downloads' | 'more' | 'vault' | null
  >(null);
  const [readerArticle, setReaderArticle] = useState<NewsArticle | null>(null);
  const [commandOpen, setCommandOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);

  const [bookmarkedIds, setBookmarkedIds] = useState<string[]>(() => {
    try {
      const raw = localStorage.getItem(BOOKMARKS_KEY);
      return raw ? (JSON.parse(raw) as string[]) : [];
    } catch {
      return [];
    }
  });

  const [bookmarkedTabs, setBookmarkedTabs] = useState<string[]>([]);

  useEffect(() => {
    try {
      localStorage.setItem(BOOKMARKS_KEY, JSON.stringify(bookmarkedIds));
    } catch {
      // ignore storage quota failures
    }
  }, [bookmarkedIds]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setActivePopover(null);
        setCommandOpen(false);
        setSettingsOpen(false);
        setReaderArticle(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const navigateToTab = (id: TabId) => {
    setActivePopover(null);
    if (id === activeTabId) return;
    const nextHistory = [...history.slice(0, historyIndex + 1), id];
    setHistory(nextHistory);
    setHistoryIndex(nextHistory.length - 1);
  };

  const handleCloseTab = (id: TabId) => {
    if (tabs.length <= 1) return;
    const remaining = tabs.filter((t) => t.id !== id);
    setTabs(remaining);
    if (activeTabId === id) {
      navigateToTab(remaining[0].id);
    }
  };

  const handleNewTab = () => {
    const newId = `newtab-${Date.now()}`;
    const newTab: BrowserTab = {
      id: newId,
      title: 'New Tab',
      url: 'nova://start',
      icon: 'globe',
      closable: true,
    };
    setTabs((prev) => [...prev, newTab]);
    navigateToTab(newId);
  };

  const handleReload = () => {
    setIsReloading(true);
    setBlockedCount((c) => c + (shieldStrict ? 3 : 1));
    setTimeout(() => setIsReloading(false), 450);
  };

  const handleGoHome = () => {
    setPageUrl('');
    setPageError('');
    if (!tabs.some((t) => t.id === 'discover')) {
      setTabs((prev) => [INITIAL_TABS[0], ...prev]);
    }
    setSelectedCategory('Top News');
    setSearchQuery('');
    setActiveTrendingId(null);
    navigateToTab('discover');
  };

  const handleSelectTrending = (topic: TrendingTopic) => {
    if (activeTrendingId === topic.id) {
      setActiveTrendingId(null);
      setSearchQuery('');
      return;
    }
    setActiveTrendingId(topic.id);
    setSearchQuery(topic.query);
    if (activeTabId !== 'discover') {
      navigateToTab('discover');
    }
  };

  const handleClearFilters = () => {
    setSelectedCategory('Top News');
    setSearchQuery('');
    setActiveTrendingId(null);
  };

  const handleToggleBookmark = (id: string) => {
    setBookmarkedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  // Real browsing: every address is checked by Nova Shield before it loads.
  const openWeb = async (input: string) => {
    const invoke = (window as any).__TAURI__?.core.invoke;
    if (!invoke) return;
    setPageError('');
    try {
      const res = await invoke('omnibox_resolve', { input });
      if (res.kind === 'none' || res.kind === 'internal') return;
      const check = await invoke('nav_check', { url: res.target });
      if (!check.allowed) {
        setPageUrl('');
        setPageError(`Blocked by Nova Shield: ${check.verdict.primary_reason || res.target}`);
        return;
      }
      setPageUrl(res.target);
      invoke('nav_visited', { url: res.target, title: res.target, verdict: 'allow' });
    } catch (e) {
      setPageError(String(e));
    }
  };

  const handleSearchSubmit = () => {
    const q = searchQuery.trim().toLowerCase();
    if (q === 'nova://markets') return navigateToTab('markets');
    if (q === 'nova://storage') return navigateToTab('storage');
    if (q === 'nova://dev') return navigateToTab('dev');
    if (q === 'nova://ai-lab') return navigateToTab('ai');
    if (q === 'nova://newtab') return handleGoHome();
    if (q) void openWeb(searchQuery.trim());
  };

  const handleVoiceSearch = () => {
    setIsListening(true);
    setTimeout(() => {
      setIsListening(false);
      setSearchQuery('Lunar');
      navigateToTab('discover');
    }, 650);
  };

  const renderMainViewport = () => {
    if (activeTabId === 'discover') {
      return (
        <DiscoverFeed
          selectedCategory={selectedCategory}
          onSelectCategory={(cat) => {
            setSelectedCategory(cat);
            setSearchQuery('');
            setActiveTrendingId(null);
          }}
          searchQuery={searchQuery}
          onSelectTrending={handleSelectTrending}
          activeTrendingId={activeTrendingId}
          onClearFilters={handleClearFilters}
          bookmarkedIds={bookmarkedIds}
          onToggleBookmark={handleToggleBookmark}
          onOpenArticle={(article) => setReaderArticle(article)}
        />
      );
    }
    if (activeTabId === 'markets') return <DexMarketsView />;
    if (activeTabId === 'storage') return <CloudStorageView />;
    if (activeTabId === 'dev') return <DevWorkspaceView />;
    if (activeTabId === 'ai') return <AiLaboratoryView />;
    return <NewTabView onNavigate={navigateToTab} />;
  };

  return (
    <div
      className="min-h-screen bg-[#060708] flex items-center justify-center"
      onClick={() => activePopover && setActivePopover(null)}
    >
      {/* Nova Browser Window Frame */}
      <div
        className="w-full min-h-screen bg-[#0a0c0e] border border-[#22272c] shadow-[0_24px_80px_rgba(0,0,0,0.85)] overflow-hidden flex flex-col"
        onClick={(e) => e.stopPropagation()}
      >
        <BrowserChrome
          tabs={tabs}
          activeTabId={activeTabId}
          onSelectTab={navigateToTab}
          onCloseTab={handleCloseTab}
          onNewTab={handleNewTab}
          searchQuery={searchQuery}
          onSearchChange={(val) => {
            setSearchQuery(val);
            if (!val) setActiveTrendingId(null);
          }}
          onSearchSubmit={handleSearchSubmit}
          sidebarOpen={sidebarOpen}
          onToggleSidebar={() => setSidebarOpen((o) => !o)}
          workspaceId={workspaceId}
          onChangeWorkspace={setWorkspaceId}
          regionCode={regionCode}
          onChangeRegion={setRegionCode}
          shieldStrict={shieldStrict}
          onToggleShieldPopover={() =>
            setActivePopover(activePopover === 'shield' ? null : 'shield')
          }
          onToggleDownloadsPopover={() =>
            setActivePopover(activePopover === 'downloads' ? null : 'downloads')
          }
          onOpenSettings={() => setSettingsOpen(true)}
          onReload={handleReload}
          isReloading={isReloading}
          canGoBack={historyIndex > 0}
          canGoForward={historyIndex < history.length - 1}
          onGoBack={() => setHistoryIndex((i) => Math.max(0, i - 1))}
          onGoForward={() => setHistoryIndex((i) => Math.min(history.length - 1, i + 1))}
          onGoHome={handleGoHome}
          isCurrentBookmarked={bookmarkedTabs.includes(activeTabId)}
          onTogglePageBookmark={() =>
            setBookmarkedTabs((prev) =>
              prev.includes(activeTabId)
                ? prev.filter((id) => id !== activeTabId)
                : [...prev, activeTabId]
            )
          }
          activePopover={activePopover}
          setActivePopover={setActivePopover}
          onOpenCommandPalette={() => setCommandOpen(true)}
          onVoiceSearch={handleVoiceSearch}
          isListening={isListening}
          blockedCount={blockedCount}
          onToggleShieldMode={() => setShieldStrict((s) => !s)}
          bookmarkedCount={bookmarkedIds.length}
        />

        {/* Browser Body: Optional Sidebar + Active Tab Viewport */}
        <div className="flex flex-1 min-h-[600px] bg-[#0a0c0e]">
          <SidebarDrawer
            open={sidebarOpen}
            onClose={() => setSidebarOpen(false)}
            bookmarkedIds={bookmarkedIds}
            onOpenArticle={(article) => setReaderArticle(article)}
            onRemoveBookmark={handleToggleBookmark}
            tabs={tabs}
            onSelectTab={navigateToTab}
          />

          <main className="flex-1 min-w-0">{pageError ? (
              <p className="p-8 text-rose-300">{pageError}</p>
            ) : pageUrl ? (
              <iframe
                title="page"
                src={pageUrl}
                className="w-full h-full min-h-[600px] bg-white border-0"
                sandbox="allow-scripts allow-forms allow-same-origin allow-popups"
              />
            ) : (
              renderMainViewport()
            )}</main>
        </div>
      </div>

      {/* Modals */}
      <ReaderModal
        article={readerArticle}
        onClose={() => setReaderArticle(null)}
        isSaved={readerArticle ? bookmarkedIds.includes(readerArticle.id) : false}
        onToggleBookmark={handleToggleBookmark}
      />

      <CommandPaletteModal
        open={commandOpen}
        onClose={() => setCommandOpen(false)}
        tabs={tabs}
        onSelectTab={navigateToTab}
        onSelectArticle={(article) => setReaderArticle(article)}
      />

      <SettingsModal
        open={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        shieldStrict={shieldStrict}
        onToggleShield={() => setShieldStrict((s) => !s)}
        onClearBookmarks={() => setBookmarkedIds([])}
        bookmarkedCount={bookmarkedIds.length}
      />
    </div>
  );
}
