import { useState } from 'react';
import {
  ArrowUpRight,
  Cloud,
  Code2,
  Copy,
  Check,
  FileText,
  Globe,
  Lock,
  Play,
  Sparkles,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import { MARKET_TICKERS, STORAGE_FILES, TabId } from '../data/novaData';

export function DexMarketsView() {
  const [filter, setFilter] = useState<'all' | 'gainers'>('all');
  const rows =
    filter === 'gainers' ? MARKET_TICKERS.filter((t) => t.positive) : MARKET_TICKERS;

  return (
    <div className="p-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Dex &amp; Markets</h2>
          <p className="text-xs text-slate-400">
            Real-time sector indices aligned with Discover technology briefings
          </p>
        </div>
        <div className="flex items-center gap-1.5 p-1 rounded-lg bg-[#111518] border border-[#20252b]">
          <button
            type="button"
            onClick={() => setFilter('all')}
            className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              filter === 'all'
                ? 'bg-[#192420] text-emerald-300'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            All Indices
          </button>
          <button
            type="button"
            onClick={() => setFilter('gainers')}
            className={`px-3 py-1 rounded-md text-xs font-medium transition-colors cursor-pointer ${
              filter === 'gainers'
                ? 'bg-[#192420] text-emerald-300'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Gainers Only
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-[#0e1113] border border-[#1f2429] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#1d2227] text-[11.5px] text-slate-400">
                <th className="py-3 px-4 font-medium">Ticker</th>
                <th className="py-3 px-4 font-medium">Index Name</th>
                <th className="py-3 px-4 font-medium text-right">Last Price</th>
                <th className="py-3 px-4 font-medium text-right">24h Change</th>
                <th className="py-3 px-4 font-medium text-right">24h Volume</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#181c20] text-xs">
              {rows.map((item) => (
                <tr key={item.symbol} className="hover:bg-[#13171b] transition-colors">
                  <td className="py-3 px-4 font-mono font-semibold text-slate-100">
                    {item.symbol}
                  </td>
                  <td className="py-3 px-4 text-slate-300">{item.name}</td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-100">
                    ${item.price}
                  </td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums">
                    <span
                      className={`inline-flex items-center gap-1 font-medium ${
                        item.positive ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {item.positive ? (
                        <TrendingUp className="w-3 h-3" />
                      ) : (
                        <TrendingDown className="w-3 h-3" />
                      )}
                      {item.change}
                    </span>
                  </td>
                  <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400">
                    {item.volume}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export function CloudStorageView() {
  const [copiedFile, setCopiedFile] = useState<string | null>(null);

  const handleCopyHash = (name: string) => {
    navigator.clipboard?.writeText(`nova://vault/${name}`).catch(() => {});
    setCopiedFile(name);
    setTimeout(() => setCopiedFile(null), 1600);
  };

  return (
    <div className="p-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Cloud Storage Vault</h2>
          <p className="text-xs text-slate-400">
            Client-encrypted workspace datasets and verified mission archives
          </p>
        </div>
        <div className="text-xs font-mono tabular-nums text-emerald-400 bg-[#0d2019] border border-emerald-500/35 px-3 py-1.5 rounded-lg">
          1.33 GB / 50.0 GB Used
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {STORAGE_FILES.map((file) => (
          <div
            key={file.name}
            className="flex items-center justify-between gap-3 p-4 rounded-xl bg-[#0e1113] border border-[#1f2429] hover:border-[#2e353d] transition-colors"
          >
            <div className="flex items-center gap-3 min-w-0">
              <div className="p-2.5 rounded-lg bg-[#14191d] border border-[#232930] text-emerald-400 shrink-0">
                <FileText className="w-4 h-4" />
              </div>
              <div className="min-w-0">
                <div className="text-xs font-semibold text-slate-100 truncate">
                  {file.name}
                </div>
                <div className="flex items-center gap-2 text-[11px] text-slate-400 font-mono tabular-nums mt-0.5">
                  <span>{file.size}</span>
                  <span>·</span>
                  <span className="inline-flex items-center gap-1 text-emerald-400">
                    <Lock className="w-2.5 h-2.5" />
                    {file.encrypted}
                  </span>
                  <span>·</span>
                  <span>{file.updated}</span>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => handleCopyHash(file.name)}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[#14191e] border border-[#242b32] text-[11px] text-slate-300 hover:text-white shrink-0 cursor-pointer"
            >
              {copiedFile === file.name ? (
                <>
                  <Check className="w-3 h-3 text-emerald-400" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="w-3 h-3" />
                  <span>URI</span>
                </>
              )}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

export function DevWorkspaceView() {
  const [endpoint, setEndpoint] = useState('https://api.nova.local/v2/telemetry/lunar');
  const [output, setOutput] = useState(
    JSON.stringify(
      {
        status: 200,
        shield: 'strict-isolated',
        protocol: 'post-quantum-tls-1.3',
        orbitInsertionDeltaV: '142.6 m/s',
        verified: true,
      },
      null,
      2
    )
  );

  const runProbe = () => {
    setOutput(
      JSON.stringify(
        {
          status: 200,
          endpoint,
          timestamp: new Date().toISOString(),
          shield: 'strict-isolated',
          handshake: 'ML-KEM-768',
        },
        null,
        2
      )
    );
  };

  return (
    <div className="p-6 space-y-4">
      <div>
        <h2 className="text-lg font-semibold text-slate-100">Dev Workspace</h2>
        <p className="text-xs text-slate-400">
          Sandboxed endpoint inspector and zero-trust header verifier
        </p>
      </div>

      <div className="flex flex-wrap gap-2">
        <input
          type="text"
          value={endpoint}
          onChange={(e) => setEndpoint(e.target.value)}
          aria-label="Inspect URL"
          className="flex-1 min-w-[240px] px-3 py-2 rounded-lg bg-[#0e1114] border border-[#23282e] font-mono text-xs text-slate-200 focus:outline-none focus:border-emerald-500/50"
        />
        <button
          type="button"
          onClick={runProbe}
          className="flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-medium text-white transition-colors cursor-pointer"
        >
          <Play className="w-3.5 h-3.5" />
          <span>Run Probe</span>
        </button>
      </div>

      <pre className="p-4 rounded-xl bg-[#0a0d0f] border border-[#1f2429] font-mono text-xs text-emerald-300 overflow-x-auto leading-relaxed">
        {output}
      </pre>
    </div>
  );
}

export function AiLaboratoryView() {
  const [selectedPreset, setSelectedPreset] = useState<'brief' | 'quantum' | 'energy'>('brief');

  const summaries: Record<'brief' | 'quantum' | 'energy', { title: string; points: string[] }> = {
    brief: {
      title: 'Cislunar Autonomous Logistics Synthesis',
      points: [
        'Uncrewed cargo insertion achieved 18% lower propellant usage via optical closed-loop navigation.',
        'Modular power relays onboard will anchor surface compute nodes later this year.',
      ],
    },
    quantum: {
      title: 'Post-Quantum Settlement Standard Brief',
      points: [
        'Interbank clearing networks completed lattice-based ML-KEM hardware transitions.',
        'Zero measurable transaction latency increase recorded across optical backbones.',
      ],
    },
    energy: {
      title: 'Solid-State EV & Clean Grid Convergence',
      points: [
        '2,500 fleet vehicles entered winter telemetry trials with >94% sub-zero retention.',
        'Grid-scale storage equities led clean energy gains on newly enacted tax credits.',
      ],
    },
  };

  const active = summaries[selectedPreset];

  return (
    <div className="p-6 space-y-5">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">AI Laboratory</h2>
          <p className="text-xs text-slate-400">
            Local research synthesis across verified Discover briefings
          </p>
        </div>
        <Sparkles className="w-5 h-5 text-emerald-400 shrink-0" />
      </div>

      <div className="flex flex-wrap gap-2">
        {(
          [
            ['brief', 'Lunar Logistics'],
            ['quantum', 'Quantum Cryptography'],
            ['energy', 'EV & Clean Grid'],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setSelectedPreset(key)}
            className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
              selectedPreset === key
                ? 'bg-[#0e221b] border-emerald-500/45 text-emerald-300'
                : 'bg-[#101417] border-[#21262c] text-slate-400 hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      <div className="rounded-xl bg-[#0e1113] border border-[#1f2429] p-5 space-y-3">
        <h3 className="text-sm font-semibold text-slate-100">{active.title}</h3>
        <ul className="space-y-2 text-xs text-slate-300 list-disc pl-4 leading-relaxed">
          {active.points.map((pt) => (
            <li key={pt}>{pt}</li>
          ))}
        </ul>
      </div>
    </div>
  );
}

export function NewTabView({ onNavigate }: { onNavigate: (tabId: TabId) => void }) {
  const destinations = [
    { id: 'discover', title: 'Discover & Feeds', desc: 'Verified news & trending sparks', icon: Globe },
    { id: 'markets', title: 'Dex & Markets', desc: 'Sector indices & live prices', icon: TrendingUp },
    { id: 'storage', title: 'Cloud Storage', desc: 'Zero-knowledge file vault', icon: Cloud },
    { id: 'dev', title: 'Dev Workspace', desc: 'Endpoint & TLS probe', icon: Code2 },
  ];

  return (
    <div className="p-8 sm:p-12 max-w-3xl mx-auto text-center space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-slate-100 mb-1">New Private Tab</h2>
        <p className="text-xs text-slate-400">
          Choose a Nova Workspace surface or type a topic in the omnibox above.
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-left">
        {destinations.map((dest) => {
          const Icon = dest.icon;
          return (
            <button
              key={dest.id}
              type="button"
              onClick={() => onNavigate(dest.id)}
              className="group flex items-center justify-between p-4 rounded-xl bg-[#0e1114] border border-[#1f2429] hover:border-emerald-500/40 transition-colors cursor-pointer"
            >
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-lg bg-[#141a1e] text-emerald-400">
                  <Icon className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-semibold text-slate-100">{dest.title}</div>
                  <div className="text-[11px] text-slate-400">{dest.desc}</div>
                </div>
              </div>
              <ArrowUpRight className="w-4 h-4 text-slate-500 group-hover:text-emerald-400 transition-colors" />
            </button>
          );
        })}
      </div>
    </div>
  );
}
