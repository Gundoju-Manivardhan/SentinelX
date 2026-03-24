import React from 'react';
import { AlertTriangle, ExternalLink, Image, FileCode } from 'lucide-react';
import type { BodyAnalysisResult } from '../types';

interface Props {
  bodyResult: BodyAnalysisResult;
}

function ScoreBar({ label, value, color }: { label: string; value: number; color: string }) {
  return (
    <div>
      <div className="flex justify-between text-xs text-gray-400 mb-1">
        <span>{label}</span>
        <span className="font-mono">{value}/100</span>
      </div>
      <div className="h-2 bg-gray-700 rounded-full overflow-hidden">
        <div
          className={`h-full rounded-full transition-all duration-500 ${color}`}
          style={{ width: `${Math.min(100, value)}%` }}
        />
      </div>
    </div>
  );
}

export default function BodyAnalysis({ bodyResult }: Props) {
  return (
    <div className="space-y-5">
      {/* Score bars */}
      <div className="space-y-3">
        <ScoreBar label="Urgency Score" value={bodyResult.urgencyScore} color="bg-yellow-500" />
        <ScoreBar label="Threat Score" value={bodyResult.threatScore} color="bg-red-500" />
        <ScoreBar
          label="Impersonation Score"
          value={bodyResult.impersonationScore}
          color="bg-orange-500"
        />
      </div>

      {/* Phishing keywords */}
      {bodyResult.phishingKeywords.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-2 flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            Phishing Keywords ({bodyResult.phishingKeywords.length})
          </h4>
          <div className="flex flex-wrap gap-2">
            {bodyResult.phishingKeywords.map((kw, i) => (
              <span
                key={i}
                className="bg-red-500/10 text-red-300 border border-red-500/30 text-xs px-2.5 py-1 rounded-full"
              >
                {kw}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Links */}
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
        <StatCard label="Total Links" value={bodyResult.linkCount} icon={<ExternalLink className="w-4 h-4 text-indigo-400" />} />
        <StatCard
          label="External Images"
          value={bodyResult.externalImages}
          icon={<Image className="w-4 h-4 text-yellow-400" />}
          warn={bodyResult.externalImages > 0}
        />
        <StatCard
          label="HTML Forms"
          value={bodyResult.formCount}
          icon={<FileCode className="w-4 h-4 text-orange-400" />}
          warn={bodyResult.formCount > 0}
        />
      </div>

      {/* Suspicious links */}
      {bodyResult.suspiciousLinks.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-2 flex items-center gap-1.5">
            <ExternalLink className="w-4 h-4 text-yellow-400" />
            Suspicious Links ({bodyResult.suspiciousLinks.length})
          </h4>
          <ul className="space-y-1.5">
            {bodyResult.suspiciousLinks.map((link, i) => (
              <li
                key={i}
                className="bg-gray-800 border border-gray-700 rounded px-3 py-1.5 text-xs font-mono text-yellow-300 truncate"
              >
                {link}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Details */}
      {bodyResult.details.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-2">Details</h4>
          <ul className="space-y-1">
            {bodyResult.details.map((d, i) => (
              <li key={i} className="text-sm text-gray-400 flex items-start gap-2">
                <span className="inline-block w-1.5 h-1.5 rounded-full bg-gray-600 mt-1.5 shrink-0" />
                {d}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function StatCard({
  label,
  value,
  icon,
  warn = false,
}: {
  label: string;
  value: number;
  icon: React.ReactNode;
  warn?: boolean;
}) {
  return (
    <div className={`bg-gray-800 rounded-lg px-3 py-2.5 flex items-center gap-2 border ${warn && value > 0 ? 'border-yellow-500/40' : 'border-gray-700'}`}>
      {icon}
      <div>
        <p className="text-xs text-gray-400">{label}</p>
        <p className={`text-lg font-bold ${warn && value > 0 ? 'text-yellow-400' : 'text-white'}`}>
          {value}
        </p>
      </div>
    </div>
  );
}
