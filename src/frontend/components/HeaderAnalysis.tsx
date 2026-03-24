import React from 'react';
import {
  AlertTriangle,
  CheckCircle,
  XCircle,
  Clock,
  Globe,
  Link,
} from 'lucide-react';
import type { HeaderAnalysisResult } from '../types';

interface Props {
  headerResult: HeaderAnalysisResult;
}

const SEVERITY_COLOR: Record<string, string> = {
  high: 'text-red-400',
  medium: 'text-yellow-400',
  low: 'text-orange-400',
};

export default function HeaderAnalysis({ headerResult }: Props) {
  return (
    <div className="space-y-5">
      {/* Status row */}
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
        <StatusBadge
          label="Header Chain"
          ok={headerResult.headerChainValid}
          okText="Valid"
          badText="Invalid"
        />
        <StatusBadge
          label="Time Anomaly"
          ok={!headerResult.timeAnomaly}
          okText="Normal"
          badText="Detected"
          invertIcon
        />
        {headerResult.originCountry && (
          <div className="flex items-center gap-2 bg-gray-800 rounded-lg px-3 py-2">
            <Globe className="w-4 h-4 text-indigo-400 shrink-0" />
            <div>
              <p className="text-xs text-gray-400">Origin Country</p>
              <p className="text-sm font-medium text-white">{headerResult.originCountry}</p>
            </div>
          </div>
        )}
      </div>

      {/* Spoofing indicators */}
      {headerResult.spoofingIndicators.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-2 flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            Spoofing Indicators ({headerResult.spoofingIndicators.length})
          </h4>
          <ul className="space-y-2">
            {headerResult.spoofingIndicators.map((ind, i) => (
              <li
                key={i}
                className="bg-gray-800 border border-gray-700 rounded-lg px-3 py-2.5 flex items-start gap-2"
              >
                <AlertTriangle
                  className={`w-4 h-4 mt-0.5 shrink-0 ${SEVERITY_COLOR[ind.severity] ?? 'text-yellow-400'}`}
                />
                <div>
                  <span className="text-sm font-medium text-gray-200">{ind.type}</span>
                  <p className="text-xs text-gray-400 mt-0.5">{ind.description}</p>
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Suspicious headers */}
      {headerResult.suspiciousHeaders.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-2 flex items-center gap-1.5">
            <Link className="w-4 h-4 text-yellow-400" />
            Suspicious Headers
          </h4>
          <div className="flex flex-wrap gap-2">
            {headerResult.suspiciousHeaders.map((h, i) => (
              <span
                key={i}
                className="bg-yellow-500/10 text-yellow-300 border border-yellow-500/30 text-xs px-2.5 py-1 rounded-full font-mono"
              >
                {h}
              </span>
            ))}
          </div>
        </div>
      )}

      {/* Details */}
      {headerResult.details.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-2">Details</h4>
          <ul className="space-y-1">
            {headerResult.details.map((d, i) => (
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

function StatusBadge({
  label,
  ok,
  okText,
  badText,
  invertIcon = false,
}: {
  label: string;
  ok: boolean;
  okText: string;
  badText: string;
  invertIcon?: boolean;
}) {
  const isGood = invertIcon ? !ok : ok;
  return (
    <div className="flex items-center gap-2 bg-gray-800 rounded-lg px-3 py-2">
      {isGood ? (
        <CheckCircle className="w-4 h-4 text-green-400 shrink-0" />
      ) : (
        <XCircle className="w-4 h-4 text-red-400 shrink-0" />
      )}
      <div>
        <p className="text-xs text-gray-400">{label}</p>
        <p className={`text-sm font-medium ${isGood ? 'text-green-400' : 'text-red-400'}`}>
          {isGood ? okText : badText}
        </p>
      </div>
    </div>
  );
}
