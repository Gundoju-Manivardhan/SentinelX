import React from 'react';
import { User, Globe, TrendingUp } from 'lucide-react';
import type { ReputationResult } from '../types';

interface Props {
  senderRep: ReputationResult;
  domainRep: ReputationResult;
}

const RISK_COLOR: Record<string, string> = {
  safe: 'text-green-400 bg-green-500/10 border-green-500/30',
  low: 'text-lime-400 bg-lime-500/10 border-lime-500/30',
  medium: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30',
  high: 'text-orange-400 bg-orange-500/10 border-orange-500/30',
  critical: 'text-red-400 bg-red-500/10 border-red-500/30',
};

function scoreBarColor(score: number): string {
  if (score <= 20) return 'bg-green-500';
  if (score <= 40) return 'bg-lime-500';
  if (score <= 60) return 'bg-yellow-500';
  if (score <= 80) return 'bg-orange-500';
  return 'bg-red-500';
}

function RepCard({
  title,
  icon,
  rep,
}: {
  title: string;
  icon: React.ReactNode;
  rep: ReputationResult;
}) {
  const badgeClass = RISK_COLOR[rep.riskLevel?.toLowerCase()] ?? RISK_COLOR['medium'];
  return (
    <div className="bg-gray-800 border border-gray-700 rounded-xl p-4 space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          {icon}
          <h4 className="text-sm font-semibold text-gray-200">{title}</h4>
        </div>
        <span className={`text-xs font-semibold px-2.5 py-0.5 rounded-full border capitalize ${badgeClass}`}>
          {rep.riskLevel ?? 'unknown'}
        </span>
      </div>

      {/* Score bar */}
      <div>
        <div className="flex justify-between text-xs text-gray-400 mb-1">
          <span>Risk Score</span>
          <span className="font-mono">{rep.score}/100</span>
        </div>
        <div className="h-2.5 bg-gray-700 rounded-full overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-500 ${scoreBarColor(rep.score)}`}
            style={{ width: `${Math.min(100, rep.score)}%` }}
          />
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 gap-3">
        {rep.totalAnalyzed !== undefined && (
          <Stat label="Total Analyzed" value={String(rep.totalAnalyzed)} />
        )}
        {rep.phishingRate !== undefined && (
          <Stat label="Phishing Rate" value={`${rep.phishingRate.toFixed(1)}%`} warn={rep.phishingRate > 20} />
        )}
        {rep.age !== undefined && (
          <Stat label="Domain Age (days)" value={String(rep.age)} />
        )}
        {rep.isThreatListed !== undefined && (
          <Stat
            label="Threat Listed"
            value={rep.isThreatListed ? 'Yes' : 'No'}
            warn={rep.isThreatListed}
          />
        )}
      </div>

      {/* Details */}
      {rep.details.length > 0 && (
        <ul className="space-y-1">
          {rep.details.map((d, i) => (
            <li key={i} className="text-xs text-gray-400 flex items-start gap-2">
              <span className="inline-block w-1.5 h-1.5 rounded-full bg-gray-600 mt-1 shrink-0" />
              {d}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Stat({ label, value, warn = false }: { label: string; value: string; warn?: boolean }) {
  return (
    <div className="bg-gray-900 rounded-lg px-3 py-2">
      <p className="text-xs text-gray-500">{label}</p>
      <p className={`text-sm font-semibold mt-0.5 ${warn ? 'text-red-400' : 'text-white'}`}>{value}</p>
    </div>
  );
}

export default function ReputationScore({ senderRep, domainRep }: Props) {
  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
      <RepCard
        title="Sender Reputation"
        icon={<User className="w-4 h-4 text-indigo-400" />}
        rep={senderRep}
      />
      <RepCard
        title="Domain Reputation"
        icon={<Globe className="w-4 h-4 text-purple-400" />}
        rep={domainRep}
      />
    </div>
  );
}
