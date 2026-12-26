export type TabId = 'discover' | 'markets' | 'storage' | 'dev' | 'ai' | string;

export interface BrowserTab {
  id: TabId;
  title: string;
  url: string;
  icon: 'globe' | 'chart' | 'cloud' | 'code' | 'sparkles' | 'plus';
  closable?: boolean;
}

export interface TrendingTopic {
  id: string;
  title: string;
  delta?: string;
  sourcesCount: number;
  trendColor: 'emerald' | 'sky' | 'indigo';
  sparkPath: string;
  query: string;
}

export type CategoryName =
  | 'Top News'
  | 'Technology'
  | 'Business & Finance'
  | 'Sports'
  | 'Entertainment'
  | 'Science & Space'
  | 'Health & Fitness';

export interface NewsArticle {
  id: string;
  title: string;
  source: string;
  verified: boolean;
  timeAgo: string;
  excerpt: string;
  fullBody: string[];
  image: string;
  category: Exclude<CategoryName, 'Top News'>;
  featuredInTopNews?: boolean;
  readTime: string;
}

export const INITIAL_TABS: BrowserTab[] = [
  { id: 'discover', title: 'Discover & Feeds', url: 'nova://newtab', icon: 'globe', closable: true },
  { id: 'markets', title: 'Dex & Markets', url: 'nova://markets', icon: 'chart', closable: true },
  { id: 'storage', title: 'Cloud Storage', url: 'nova://storage', icon: 'cloud', closable: true },
  { id: 'dev', title: 'Dev Workspace', url: 'nova://dev', icon: 'code', closable: true },
  { id: 'ai', title: 'AI Laboratory', url: 'nova://ai-lab', icon: 'sparkles', closable: true },
];

export const TRENDING_TOPICS: TrendingTopic[] = [
  {
    id: 'ai-chips',
    title: 'AI Chips Regulation',
    delta: '+14.2%',
    sourcesCount: 14,
    trendColor: 'emerald',
    sparkPath: 'M2 16 L10 13 L18 14 L26 8 L34 10 L42 3',
    query: 'Quantum',
  },
  {
    id: 'starship-orbit',
    title: 'SpaceX Starship Orbit',
    delta: '+8.4%',
    sourcesCount: 3,
    trendColor: 'emerald',
    sparkPath: 'M2 15 L10 11 L18 12 L26 7 L34 8 L42 3',
    query: 'Lunar',
  },
  {
    id: 'tech-summit',
    title: 'Global Tech Summit',
    sourcesCount: 11,
    trendColor: 'sky',
    sparkPath: 'M2 14 L10 15 L18 9 L26 12 L34 6 L42 8',
    query: 'Anti-Phishing',
  },
  {
    id: 'renewable-grid',
    title: 'Renewable Grid Milestone',
    sourcesCount: 6,
    trendColor: 'sky',
    sparkPath: 'M2 15 L10 13 L18 14 L26 9 L34 11 L42 6',
    query: 'Clean Energy',
  },
  {
    id: 'market-index',
    title: 'Market Index Record',
    delta: '+18.2%',
    sourcesCount: 9,
    trendColor: 'emerald',
    sparkPath: 'M2 16 L10 14 L18 9 L26 11 L34 5 L42 2',
    query: 'Stocks',
  },
  {
    id: 'quantum-network',
    title: 'Quantum Network Test',
    sourcesCount: 7,
    trendColor: 'indigo',
    sparkPath: 'M2 14 L10 13 L18 14 L26 9 L34 10 L42 5',
    query: 'Quantum',
  },
];

export const CATEGORIES: CategoryName[] = [
  'Top News',
  'Technology',
  'Business & Finance',
  'Sports',
  'Entertainment',
  'Science & Space',
  'Health & Fitness',
];

export const NEWS_ARTICLES: NewsArticle[] = [
  {
    id: 'deep-space-logistics',
    title: 'Deep Space Logistics: First Fully Autonomous Cargo Vessel Reaches Lunar Orbit',
    source: 'Nova Science',
    verified: true,
    timeAgo: '14m ago',
    readTime: '4 min read',
    category: 'Science & Space',
    featuredInTopNews: true,
    image: '/assets/thumbs/rocket.jpg',
    excerpt:
      'The autonomous spacecraft successfully completed its orbit insertion maneuver using next-gen thruster telemetry.',
    fullBody: [
      'In a landmark demonstration for cislunar supply infrastructure, an uncrewed autonomous cargo vessel entered a stable elliptical lunar orbit early Friday morning without real-time Earth command intervention.',
      'Onboard optical navigation arrays paired with closed-loop Hall-effect thruster telemetry executed a 14-minute burn with sub-meter trajectory precision, cutting propellant overhead by 18% compared to previous mission profiles.',
      'Mission planners note the delivery payload includes modular power relays and radiation-hardened compute nodes slated to support upcoming surface research stations later this year.',
    ],
  },
  {
    id: 'quantum-cryptography',
    title: 'Quantum Cryptography Standard Adopted Across Major Financial Networks',
    source: 'TechWire',
    verified: true,
    timeAgo: '28m ago',
    readTime: '3 min read',
    category: 'Technology',
    featuredInTopNews: true,
    image: '/assets/thumbs/chip.jpg',
    excerpt:
      'Clearing houses across three continents complete hardware-level migration to lattice-based post-quantum key encapsulation.',
    fullBody: [
      'Interbank settlement networks have officially ratified and deployed a unified post-quantum cryptographic handshake across core optical backbones.',
      'Using dedicated hardware security modules built on lattice-based key encapsulation, institutions can verify high-frequency transactions without measurable latency spikes.',
      'Security auditors emphasized that the dual-key transition architecture protects archived settlement traffic against future quantum decryption threats.',
    ],
  },
  {
    id: 'solid-state-ev',
    title: 'Next-Gen Solid State EV Batteries Enter Mass Testing Phase',
    source: 'AutoFutur',
    verified: true,
    timeAgo: '48m ago',
    readTime: '5 min read',
    category: 'Technology',
    featuredInTopNews: true,
    image: '/assets/thumbs/ev.jpg',
    excerpt:
      'Pilot production lines begin 1,000-cycle urban fleet trials targeting 12-minute rapid charge recovery.',
    fullBody: [
      'Automotive consortiums have rolled out the first 2,500 test fleet vehicles equipped with ceramic-electrolyte solid-state battery packs across dense urban corridors.',
      'Early cold-weather benchmark data shows capacity retention above 94% at sub-zero temperatures while eliminating liquid thermal runaway risks.',
      'Engineers expect commercial consumer trims to follow after winter telemetry validation wraps in Q3.',
    ],
  },
  {
    id: 'sustainable-agro-tech',
    title: 'Sustainable Agro-Tech Hubs Scale Up Across Megacities',
    source: 'EcoTimes',
    verified: true,
    timeAgo: '1h ago',
    readTime: '3 min read',
    category: 'Science & Space',
    featuredInTopNews: true,
    image: '/assets/thumbs/agro.jpg',
    excerpt:
      'Closed-loop vertical hydroponic towers cut municipal produce water usage by 91% in pilot districts.',
    fullBody: [
      'Automated vertical farming facilities integrated directly into transit-adjacent urban warehouses are now supplying over 140 tons of leafy greens and root crops weekly.',
      'AI-tuned spectrum LEDs and closed-loop nutrient misting cut water consumption by over 90% relative to conventional open-field logistics.',
    ],
  },
  {
    id: 'anti-phishing-protocol',
    title: 'Global Alliance Unveils Open-Source Anti-Phishing Defense Protocol',
    source: 'Cyber Defence',
    verified: true,
    timeAgo: '1h ago',
    readTime: '4 min read',
    category: 'Technology',
    featuredInTopNews: true,
    image: '/assets/thumbs/cyber.jpg',
    excerpt:
      'Browser vendors and DNS resolvers align on zero-knowledge domain attestation to block spoofing at the edge.',
    fullBody: [
      'A coalition of browser engine maintainers and open internet registries released an open-source attestation specification designed to neutralize lookalike credential-harvesting domains before page paint.',
      'By verifying cryptographic origin proofs locally inside the browser sandbox, users receive strict protection without exposing browsing history to third-party lookup servers.',
    ],
  },
  {
    id: 'tech-stocks-surge',
    title: 'Tech Stocks Surge as Clean Energy Subsidies Take Effect',
    source: 'MarketPulse',
    verified: true,
    timeAgo: '2h ago',
    readTime: '4 min read',
    category: 'Business & Finance',
    featuredInTopNews: true,
    image: '/assets/thumbs/stocks.jpg',
    excerpt:
      'Semiconductor and grid-storage equities lead broad market gains following newly enacted infrastructure incentives.',
    fullBody: [
      'Benchmark technology and clean-grid indices closed sharply higher today after cross-border manufacturing tax credits took formal effect.',
      'Grid-scale battery integrators and power-electronics suppliers posted the strongest intraday volume as institutional funds rebalanced toward low-carbon compute infrastructure.',
    ],
  },
  {
    id: 'formula-electric-telemetry',
    title: 'Autonomous Telemetry Reshapes Endurance Motorsport Pit Strategy',
    source: 'Apex Sports',
    verified: true,
    timeAgo: '2h ago',
    readTime: '3 min read',
    category: 'Sports',
    image: '/assets/thumbs/ev.jpg',
    excerpt:
      'Real-time thermal modeling and predictive tire-wear telemetry shave crucial tenths off 24-hour endurance stints.',
    fullBody: [
      'Factory endurance racing teams unveiled predictive edge-compute telemetry suites capable of modeling battery regeneration and compound degradation lap-by-lap.',
      'Race engineers credited the real-time strategy engine with narrowing fuel-and-energy windows across variable track temperatures.',
    ],
  },
  {
    id: 'spatial-audio-cinema',
    title: 'Independent Studios Adopt Real-Time Volumetric Stage Rendering',
    source: 'Frame & Sound',
    verified: true,
    timeAgo: '3h ago',
    readTime: '4 min read',
    category: 'Entertainment',
    image: '/assets/thumbs/chip.jpg',
    excerpt:
      'Next-generation LED soundstages and spatial acoustic engines compress post-production timelines by half.',
    fullBody: [
      'Mid-budget production houses are rapidly migrating to portable real-time rendering rigs that unify camera tracking, lighting simulation, and spatial audio mixdowns on set.',
      'Directors report stronger cast performances when interacting directly with live responsive environments rather than static chroma-key backdrops.',
    ],
  },
  {
    id: 'circadian-recovery-lab',
    title: 'Wearable Photonic Sensors Track Cellular Recovery Without Charging',
    source: 'Vitality Journal',
    verified: true,
    timeAgo: '4h ago',
    readTime: '4 min read',
    category: 'Health & Fitness',
    image: '/assets/thumbs/agro.jpg',
    excerpt:
      'Body-heat harvesting biometrics monitor hydration, HRV, and sleep architecture continuously for months.',
    fullBody: [
      'Biomedical hardware researchers demonstrated an ultra-low-power photonic patch powered entirely by ambient skin-temperature differentials.',
      'Athletes participating in marathon training blocks maintained uninterrupted recovery logs without weekly charger downtime.',
    ],
  },
];

export const MARKET_TICKERS = [
  { symbol: 'NVDAX', name: 'Nova Compute Index', price: '1,284.40', change: '+4.82%', positive: true, volume: '$4.2B' },
  { symbol: 'QNTX', name: 'Quantum Lattice ETF', price: '312.15', change: '+6.14%', positive: true, volume: '$1.8B' },
  { symbol: 'SOLR', name: 'Clean Grid Storage', price: '188.90', change: '+3.45%', positive: true, volume: '$940M' },
  { symbol: 'ORBT', name: 'Cislunar Logistics', price: '94.60', change: '+8.40%', positive: true, volume: '$615M' },
  { symbol: 'CYBR', name: 'Zero-Trust Defense', price: '429.10', change: '-0.62%', positive: false, volume: '$720M' },
  { symbol: 'AGRO', name: 'Vertical Hydro Index', price: '67.35', change: '+1.94%', positive: true, volume: '$310M' },
];

export const STORAGE_FILES = [
  { name: 'lunar-telemetry-v4.parquet', size: '142.8 MB', encrypted: 'AES-256-GCM', updated: '12m ago' },
  { name: 'pqc-handshake-audit.pdf', size: '8.4 MB', encrypted: 'Zero-Knowledge', updated: '45m ago' },
  { name: 'ev-solidstate-cycles.csv', size: '64.1 MB', encrypted: 'AES-256-GCM', updated: '2h ago' },
  { name: 'nova-workspace-backup.tar.zst', size: '1.12 GB', encrypted: 'Hardware Key', updated: 'Yesterday' },
];

export const WORKSPACE_PROFILES = [
  { id: 'alpha', label: 'Alpha', desc: 'Strict isolation · Tor-free low latency' },
  { id: 'research', label: 'Research', desc: 'Academic citations & archive mode' },
  { id: 'sandbox', label: 'Sandbox', desc: 'Ephemeral session · Auto-wipe on close' },
];

export const REGIONS = [
  { code: 'IN', label: 'IN - Auto-detected' },
  { code: 'US', label: 'US - East Gateway' },
  { code: 'EU', label: 'EU - Frankfurt' },
  { code: 'JP', label: 'JP - Tokyo' },
];
