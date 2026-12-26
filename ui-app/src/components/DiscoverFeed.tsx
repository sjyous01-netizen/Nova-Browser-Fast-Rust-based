import { Bookmark, Check, Flame, RotateCcw } from 'lucide-react';
import {
  CATEGORIES,
  CategoryName,
  NEWS_ARTICLES,
  NewsArticle,
  TRENDING_TOPICS,
  TrendingTopic,
} from '../data/novaData';
import { SafeThumbnail, Sparkline } from './NovaLogo';

interface DiscoverFeedProps {
  selectedCategory: CategoryName;
  onSelectCategory: (cat: CategoryName) => void;
  searchQuery: string;
  onSelectTrending: (topic: TrendingTopic) => void;
  activeTrendingId: string | null;
  onClearFilters: () => void;
  bookmarkedIds: string[];
  onToggleBookmark: (id: string) => void;
  onOpenArticle: (article: NewsArticle) => void;
}

export function DiscoverFeed({
  selectedCategory,
  onSelectCategory,
  searchQuery,
  onSelectTrending,
  activeTrendingId,
  onClearFilters,
  bookmarkedIds,
  onToggleBookmark,
  onOpenArticle,
}: DiscoverFeedProps) {
  const normalizedQuery = searchQuery.trim().toLowerCase();

  const filteredArticles = NEWS_ARTICLES.filter((article) => {
    const matchesCategory =
      selectedCategory === 'Top News'
        ? Boolean(article.featuredInTopNews)
        : article.category === selectedCategory;

    if (!normalizedQuery) {
      return matchesCategory;
    }

    const matchesSearch =
      article.title.toLowerCase().includes(normalizedQuery) ||
      article.excerpt.toLowerCase().includes(normalizedQuery) ||
      article.source.toLowerCase().includes(normalizedQuery) ||
      article.category.toLowerCase().includes(normalizedQuery);

    return matchesSearch;
  });

  const isDefaultTopView = selectedCategory === 'Top News' && !normalizedQuery && !activeTrendingId;
  const heroArticle = filteredArticles[0];
  const topSecondary = filteredArticles.slice(1, 3);
  const bottomRow = filteredArticles.slice(3, 6);

  return (
    <div className="p-4 sm:p-5 lg:p-6 space-y-5">
      {/* Trending Now Strip */}
      <section
        aria-label="Trending Now"
        className="rounded-xl bg-[#0d1012] border border-[#1f2428] p-3.5"
      >
        <div className="flex items-center justify-between gap-2 mb-3">
          <div className="flex items-center gap-2">
            <Flame className="w-4 h-4 text-orange-400 shrink-0" />
            <h2 className="text-[13px] font-semibold text-slate-100 tracking-tight">
              Trending Now
            </h2>
          </div>

          {(activeTrendingId || normalizedQuery) && (
            <button
              type="button"
              onClick={onClearFilters}
              className="flex items-center gap-1.5 text-[11px] font-medium text-emerald-400 hover:text-emerald-300 transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Reset filter</span>
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-2.5">
          {TRENDING_TOPICS.map((topic) => {
            const isSelected = activeTrendingId === topic.id;
            return (
              <button
                key={topic.id}
                type="button"
                onClick={() => onSelectTrending(topic)}
                className={`text-left rounded-lg border px-3 py-2.5 transition-colors cursor-pointer ${
                  isSelected
                    ? 'bg-[#12201b] border-emerald-500/50'
                    : 'bg-[#121619] border-[#21262b] hover:border-[#30373e] hover:bg-[#151a1e]'
                }`}
              >
                <div className="flex items-center justify-between gap-1.5 mb-1.5">
                  <span className="text-[12px] font-semibold text-slate-100 truncate">
                    {topic.title}
                  </span>
                  {topic.delta && (
                    <span className="font-mono tabular-nums text-[10.5px] font-medium text-emerald-400 bg-emerald-500/10 border border-emerald-500/25 rounded px-1.5 py-0.5 shrink-0">
                      {topic.delta}
                    </span>
                  )}
                </div>

                <div className="flex items-end justify-between gap-2">
                  <span className="text-[11px] text-slate-400 tabular-nums whitespace-nowrap">
                    Covered by {topic.sourcesCount} sources
                  </span>
                  <Sparkline path={topic.sparkPath} color={topic.trendColor} />
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Category Filter Row */}
      <div
        className="flex items-center gap-2 overflow-x-auto pb-0.5"
        role="tablist"
        aria-label="News categories"
      >
        {CATEGORIES.map((category) => {
          const isActive = selectedCategory === category && !normalizedQuery;
          return (
            <button
              key={category}
              type="button"
              role="tab"
              aria-selected={isActive}
              onClick={() => onSelectCategory(category)}
              className={`flex items-center gap-2 px-3.5 py-1.5 rounded-full border text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                isActive
                  ? 'bg-[#0e221b] border-emerald-500/50 text-emerald-300'
                  : 'bg-[#101316] border-[#22272c] text-slate-400 hover:text-slate-200 hover:border-[#313840]'
              }`}
            >
              {category === 'Top News' && (
                <span
                  className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                    isActive ? 'bg-emerald-400' : 'bg-slate-500'
                  }`}
                  aria-hidden="true"
                />
              )}
              <span>{category}</span>
            </button>
          );
        })}
      </div>

      {/* News Grid */}
      {filteredArticles.length === 0 ? (
        <div className="rounded-xl bg-[#0e1114] border border-[#1f2428] p-10 text-center">
          <p className="text-sm font-medium text-slate-200 mb-1">
            No briefings match &ldquo;{searchQuery}&rdquo;
          </p>
          <p className="text-xs text-slate-400 mb-4">
            Try clearing your search or selecting another news category.
          </p>
          <button
            type="button"
            onClick={onClearFilters}
            className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white transition-colors cursor-pointer"
          >
            Back to Top News
          </button>
        </div>
      ) : isDefaultTopView ? (
        <div className="space-y-4">
          {/* Primary Row: Hero (6 cols) + Two Medium Cards (3 cols each) */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-stretch">
            {/* Hero Card */}
            {heroArticle && (
              <article
                onClick={() => onOpenArticle(heroArticle)}
                className="lg:col-span-6 group rounded-xl bg-[#0e1113] border border-[#1f2429] hover:border-[#313840] p-4 flex flex-col sm:flex-row gap-4 transition-colors cursor-pointer"
              >
                <div className="sm:w-[46%] shrink-0 overflow-hidden rounded-lg bg-[#121619]">
                  <SafeThumbnail
                    src={heroArticle.image}
                    alt={heroArticle.title}
                    className="w-full h-52 sm:h-full object-cover group-hover:scale-[1.02] transition-transform duration-300"
                  />
                </div>

                <div className="flex-1 flex flex-col justify-between min-w-0">
                  <div>
                    <div className="flex items-start justify-between gap-2 mb-2.5">
                      <h3 className="text-[17px] sm:text-[18px] font-semibold text-slate-100 leading-[1.32] tracking-tight group-hover:text-emerald-200 transition-colors">
                        {heroArticle.title}
                      </h3>
                      <BookmarkButton
                        saved={bookmarkedIds.includes(heroArticle.id)}
                        onToggle={() => onToggleBookmark(heroArticle.id)}
                      />
                    </div>

                    <VerifiedMeta
                      source={heroArticle.source}
                      verified={heroArticle.verified}
                      timeAgo={heroArticle.timeAgo}
                    />

                    <p className="mt-3 text-[13px] text-slate-400 leading-relaxed">
                      {heroArticle.excerpt}
                    </p>
                  </div>
                </div>
              </article>
            )}

            {/* Cards 2 & 3 */}
            {topSecondary.map((article) => (
              <article
                key={article.id}
                onClick={() => onOpenArticle(article)}
                className="lg:col-span-3 group rounded-xl bg-[#0e1113] border border-[#1f2429] hover:border-[#313840] p-3.5 flex flex-col justify-between transition-colors cursor-pointer"
              >
                <div>
                  <div className="overflow-hidden rounded-lg bg-[#121619] aspect-[514/206] mb-3">
                    <SafeThumbnail
                      src={article.image}
                      alt={article.title}
                      className="w-full h-full object-cover group-hover:scale-[1.02] transition-transform duration-300"
                    />
                  </div>
                  <div className="flex items-start justify-between gap-2 mb-2">
                    <h3 className="text-[14px] font-semibold text-slate-100 leading-snug group-hover:text-emerald-200 transition-colors">
                      {article.title}
                    </h3>
                    <BookmarkButton
                      saved={bookmarkedIds.includes(article.id)}
                      onToggle={() => onToggleBookmark(article.id)}
                    />
                  </div>
                </div>

                <VerifiedMeta
                  source={article.source}
                  verified={article.verified}
                  timeAgo={article.timeAgo}
                />
              </article>
            ))}
          </div>

          {/* Secondary Row: 3 Compact Horizontal Cards */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {bottomRow.map((article) => (
              <article
                key={article.id}
                onClick={() => onOpenArticle(article)}
                className="group rounded-xl bg-[#0e1113] border border-[#1f2429] hover:border-[#313840] p-3.5 flex items-center gap-3.5 transition-colors cursor-pointer"
              >
                <div className="w-[116px] h-[94px] shrink-0 overflow-hidden rounded-lg bg-[#121619]">
                  <SafeThumbnail
                    src={article.image}
                    alt={article.title}
                    className="w-full h-full object-cover group-hover:scale-[1.03] transition-transform duration-300"
                  />
                </div>

                <div className="flex-1 min-w-0 flex flex-col justify-between self-stretch py-0.5">
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="text-[13.5px] font-semibold text-slate-100 leading-snug group-hover:text-emerald-200 transition-colors line-clamp-2">
                      {article.title}
                    </h3>
                    <BookmarkButton
                      saved={bookmarkedIds.includes(article.id)}
                      onToggle={() => onToggleBookmark(article.id)}
                    />
                  </div>

                  <div className="mt-2">
                    <VerifiedMeta
                      source={article.source}
                      verified={article.verified}
                      timeAgo={article.timeAgo}
                    />
                  </div>
                </div>
              </article>
            ))}
          </div>
        </div>
      ) : (
        /* Filtered Category or Search Results Grid */
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {filteredArticles.map((article) => (
            <article
              key={article.id}
              onClick={() => onOpenArticle(article)}
              className="group rounded-xl bg-[#0e1113] border border-[#1f2429] hover:border-[#313840] p-3.5 flex flex-col justify-between transition-colors cursor-pointer"
            >
              <div>
                <div className="overflow-hidden rounded-lg bg-[#121619] aspect-[16/9] mb-3">
                  <SafeThumbnail
                    src={article.image}
                    alt={article.title}
                    className="w-full h-full object-cover group-hover:scale-[1.02] transition-transform duration-300"
                  />
                </div>
                <div className="flex items-start justify-between gap-2 mb-1.5">
                  <h3 className="text-[14.5px] font-semibold text-slate-100 leading-snug group-hover:text-emerald-200 transition-colors">
                    {article.title}
                  </h3>
                  <BookmarkButton
                    saved={bookmarkedIds.includes(article.id)}
                    onToggle={() => onToggleBookmark(article.id)}
                  />
                </div>
                <p className="text-[12.5px] text-slate-400 leading-relaxed mb-3">
                  {article.excerpt}
                </p>
              </div>

              <VerifiedMeta
                source={article.source}
                verified={article.verified}
                timeAgo={article.timeAgo}
              />
            </article>
          ))}
        </div>
      )}
    </div>
  );
}

function VerifiedMeta({
  source,
  verified,
  timeAgo,
}: {
  source: string;
  verified: boolean;
  timeAgo: string;
}) {
  return (
    <div className="flex items-center flex-wrap gap-1.5 text-[11.5px] text-slate-400 tabular-nums">
      <span className="text-slate-400">{source}</span>
      <span aria-hidden="true">·</span>
      {verified && (
        <>
          <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
            <span className="inline-flex items-center justify-center w-3.5 h-3.5 rounded-full bg-emerald-500 text-[#07120d]">
              <Check className="w-2.5 h-2.5 stroke-[3]" />
            </span>
            <span>Verified</span>
          </span>
          <span aria-hidden="true">·</span>
        </>
      )}
      <span>{timeAgo}</span>
    </div>
  );
}

function BookmarkButton({ saved, onToggle }: { saved: boolean; onToggle: () => void }) {
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        onToggle();
      }}
      aria-label={saved ? 'Remove bookmark' : 'Bookmark article'}
      className={`p-1 rounded-md transition-colors shrink-0 cursor-pointer ${
        saved
          ? 'text-emerald-400 bg-emerald-500/15'
          : 'text-slate-500 hover:text-slate-200 hover:bg-[#1a1f24]'
      }`}
    >
      <Bookmark className={`w-3.5 h-3.5 ${saved ? 'fill-emerald-400' : ''}`} />
    </button>
  );
}
