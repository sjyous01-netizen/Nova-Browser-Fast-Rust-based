import { useState } from 'react';
import {
  Bookmark,
  Check,
  Clock,
  Globe,
  Search,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { BrowserTab, NEWS_ARTICLES, NewsArticle, TabId } from '../data/novaData';
import { SafeThumbnail } from './NovaLogo';

export function SidebarDrawer({
  open,
  onClose,
  bookmarkedIds,
  onOpenArticle,
  onRemoveBookmark,
  tabs,
  onSelectTab,
}: {
  open: boolean;
  onClose: () => void;
  bookmarkedIds: string[];
  onOpenArticle: (article: NewsArticle) => void;
  onRemoveBookmark: (id: string) => void;
  tabs: BrowserTab[];
  onSelectTab: (id: TabId) => void;
}) {
  if (!open) return null;

  const savedArticles = NEWS_ARTICLES.filter((a) => bookmarkedIds.includes(a.id));

  return (
    <aside
      aria-label="Workspace Sidebar"
      className="w-72 shrink-0 bg-[#0b0e10] border-r border-[#1c2126] p-4 flex flex-col justify-between gap-6"
    >
      <div className="space-y-5">
        <div className="flex items-center justify-between">
          <span className="text-xs font-semibold text-slate-200">Bookmarks &amp; Spaces</span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close sidebar"
            className="p-1 rounded text-slate-400 hover:text-slate-100 hover:bg-[#171c20] cursor-pointer"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>

        <div>
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-400 mb-2">
            <Bookmark className="w-3 h-3 text-emerald-400" />
            <span>Saved Briefings ({savedArticles.length})</span>
          </div>

          {savedArticles.length === 0 ? (
            <p className="text-[11.5px] text-slate-500 leading-relaxed bg-[#101417] border border-[#1d2227] rounded-lg p-3">
              Click the bookmark icon on any story to save it to your reading list.
            </p>
          ) : (
            <div className="space-y-2 max-h-64 overflow-y-auto pr-1">
              {savedArticles.map((article) => (
                <div
                  key={article.id}
                  className="group flex items-start justify-between gap-2 p-2.5 rounded-lg bg-[#111518] border border-[#1f252b] hover:border-[#2e363e] transition-colors"
                >
                  <button
                    type="button"
                    onClick={() => onOpenArticle(article)}
                    className="text-left min-w-0 flex-1 cursor-pointer"
                  >
                    <div className="text-[11.5px] font-medium text-slate-200 line-clamp-2 group-hover:text-emerald-300">
                      {article.title}
                    </div>
                    <div className="text-[10.5px] text-slate-400 mt-1">{article.source}</div>
                  </button>
                  <button
                    type="button"
                    onClick={() => onRemoveBookmark(article.id)}
                    aria-label="Remove bookmark"
                    className="p-1 rounded text-slate-500 hover:text-rose-400 shrink-0 cursor-pointer"
                  >
                    <Trash2 className="w-3 h-3" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <div>
          <div className="flex items-center gap-1.5 text-[11px] font-medium text-slate-400 mb-2">
            <Clock className="w-3 h-3 text-sky-400" />
            <span>Open Workspaces</span>
          </div>
          <div className="space-y-1">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                className="w-full flex items-center justify-between px-2.5 py-2 rounded-lg text-xs text-slate-300 hover:bg-[#14191d] transition-colors cursor-pointer"
              >
                <span className="truncate">{tab.title}</span>
                <span className="font-mono text-[10px] text-slate-500">{tab.url}</span>
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="rounded-lg bg-[#0e1915] border border-emerald-500/25 p-3 text-[11px] text-slate-300">
        <div className="flex items-center gap-1.5 font-semibold text-emerald-400 mb-1">
          <ShieldCheck className="w-3.5 h-3.5" />
          <span>Isolated Session</span>
        </div>
        Bookmarks and preferences stay stored locally on this device.
      </div>
    </aside>
  );
}

export function ReaderModal({
  article,
  onClose,
  isSaved,
  onToggleBookmark,
}: {
  article: NewsArticle | null;
  onClose: () => void;
  isSaved: boolean;
  onToggleBookmark: (id: string) => void;
}) {
  if (!article) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={article.title}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl max-h-[88vh] overflow-y-auto rounded-2xl bg-[#0e1114] border border-[#242a30] shadow-2xl"
      >
        <div className="relative h-56 sm:h-64 overflow-hidden bg-[#121619]">
          <SafeThumbnail
            src={article.image}
            alt={article.title}
            className="w-full h-full object-cover"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-[#0e1114] via-black/30 to-transparent" />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close reader"
            className="absolute top-3 right-3 p-2 rounded-lg bg-black/65 border border-white/10 text-slate-200 hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center flex-wrap gap-2 text-xs text-slate-400 tabular-nums">
              <span className="font-medium text-slate-200">{article.source}</span>
              <span>·</span>
              {article.verified && (
                <>
                  <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                    <Check className="w-3.5 h-3.5" />
                    Verified Source
                  </span>
                  <span>·</span>
                </>
              )}
              <span>{article.timeAgo}</span>
              <span>·</span>
              <span>{article.readTime}</span>
            </div>

            <button
              type="button"
              onClick={() => onToggleBookmark(article.id)}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                isSaved
                  ? 'bg-emerald-500/15 border-emerald-500/45 text-emerald-300'
                  : 'bg-[#14191e] border-[#252c33] text-slate-300 hover:text-white'
              }`}
            >
              <Bookmark className={`w-3.5 h-3.5 ${isSaved ? 'fill-emerald-400' : ''}`} />
              <span>{isSaved ? 'Saved' : 'Save'}</span>
            </button>
          </div>

          <h2 className="text-xl font-semibold text-slate-100 leading-snug">
            {article.title}
          </h2>

          <p className="text-sm text-emerald-200/80 leading-relaxed border-b border-[#1d2228] pb-4">
            {article.excerpt}
          </p>

          <div className="space-y-3 text-sm text-slate-300 leading-relaxed">
            {article.fullBody.map((para, idx) => (
              <p key={idx}>{para}</p>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

export function CommandPaletteModal({
  open,
  onClose,
  tabs,
  onSelectTab,
  onSelectArticle,
}: {
  open: boolean;
  onClose: () => void;
  tabs: BrowserTab[];
  onSelectTab: (id: TabId) => void;
  onSelectArticle: (article: NewsArticle) => void;
}) {
  const [query, setQuery] = useState('');
  if (!open) return null;

  const q = query.trim().toLowerCase();
  const matchedTabs = tabs.filter((t) => t.title.toLowerCase().includes(q));
  const matchedArticles = NEWS_ARTICLES.filter(
    (a) => a.title.toLowerCase().includes(q) || a.source.toLowerCase().includes(q)
  ).slice(0, 5);

  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center pt-24 bg-black/70 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Nova Command Palette"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-xl rounded-2xl bg-[#101417] border border-[#262d34] shadow-2xl overflow-hidden"
      >
        <div className="flex items-center gap-2.5 px-4 py-3 border-b border-[#1e2329]">
          <Search className="w-4 h-4 text-emerald-400 shrink-0" />
          <input
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Jump to tab or search briefings..."
            className="flex-1 bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          <button
            type="button"
            onClick={onClose}
            className="px-2 py-0.5 rounded bg-[#181d22] text-[11px] font-mono text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            ESC
          </button>
        </div>

        <div className="p-2 max-h-80 overflow-y-auto space-y-3">
          {matchedTabs.length > 0 && (
            <div>
              <div className="px-2.5 py-1 text-[11px] font-medium text-slate-400">
                Open Tabs
              </div>
              {matchedTabs.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    onSelectTab(t.id);
                    onClose();
                  }}
                  className="w-full flex items-center justify-between px-2.5 py-2 rounded-lg text-xs text-slate-200 hover:bg-[#181e23] cursor-pointer"
                >
                  <span className="flex items-center gap-2">
                    <Globe className="w-3.5 h-3.5 text-emerald-400" />
                    {t.title}
                  </span>
                  <span className="font-mono text-[11px] text-slate-500">{t.url}</span>
                </button>
              ))}
            </div>
          )}

          {matchedArticles.length > 0 && (
            <div>
              <div className="px-2.5 py-1 text-[11px] font-medium text-slate-400">
                Discover Briefings
              </div>
              {matchedArticles.map((article) => (
                <button
                  key={article.id}
                  type="button"
                  onClick={() => {
                    onSelectArticle(article);
                    onClose();
                  }}
                  className="w-full flex items-center justify-between gap-3 px-2.5 py-2 rounded-lg text-left text-xs text-slate-200 hover:bg-[#181e23] cursor-pointer"
                >
                  <span className="truncate">{article.title}</span>
                  <span className="text-[11px] text-slate-400 shrink-0">{article.source}</span>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function SettingsModal({
  open,
  onClose,
  shieldStrict,
  onToggleShield,
  onClearBookmarks,
  bookmarkedCount,
}: {
  open: boolean;
  onClose: () => void;
  shieldStrict: boolean;
  onToggleShield: () => void;
  onClearBookmarks: () => void;
  bookmarkedCount: number;
}) {
  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Nova Browser Settings"
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-2xl bg-[#101417] border border-[#262d34] shadow-2xl p-5 space-y-4"
      >
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Browser Preferences</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close settings"
            className="p-1 rounded text-slate-400 hover:text-slate-200 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="space-y-3 text-xs">
          <div className="flex items-center justify-between p-3 rounded-xl bg-[#14191d] border border-[#21272e]">
            <div>
              <div className="font-medium text-slate-200">Strict Privacy Shield</div>
              <div className="text-[11px] text-slate-400">
                Block third-party scripts and fingerprinting
              </div>
            </div>
            <button
              type="button"
              onClick={onToggleShield}
              className={`px-3 py-1 rounded-md font-medium cursor-pointer transition-colors ${
                shieldStrict
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'bg-[#1b2127] text-slate-300 border border-[#2c343d]'
              }`}
            >
              {shieldStrict ? 'Active' : 'Standard'}
            </button>
          </div>

          <div className="flex items-center justify-between p-3 rounded-xl bg-[#14191d] border border-[#21272e]">
            <div>
              <div className="font-medium text-slate-200">Saved Reading List</div>
              <div className="text-[11px] text-slate-400 tabular-nums">
                {bookmarkedCount} bookmarked stories stored locally
              </div>
            </div>
            <button
              type="button"
              onClick={onClearBookmarks}
              disabled={bookmarkedCount === 0}
              className="px-3 py-1 rounded-md bg-[#1b2127] hover:bg-rose-500/20 text-slate-300 hover:text-rose-300 border border-[#2c343d] disabled:opacity-40 cursor-pointer transition-colors"
            >
              Clear
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
