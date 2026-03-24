import React from 'react';
import { Paperclip, AlertTriangle, ShieldAlert, FileX } from 'lucide-react';
import type { AttachmentAnalysisResult } from '../types';

interface Props {
  attachmentResult: AttachmentAnalysisResult;
}

function fileIcon(filename: string) {
  const ext = filename.split('.').pop()?.toLowerCase() ?? '';
  const dangerous = ['exe', 'bat', 'cmd', 'vbs', 'js', 'scr', 'ps1', 'msi', 'dmg'];
  if (dangerous.includes(ext)) return <FileX className="w-4 h-4 text-red-400" />;
  return <Paperclip className="w-4 h-4 text-gray-400" />;
}

export default function AttachmentAnalyzer({ attachmentResult }: Props) {
  const hasSuspicious = attachmentResult.suspiciousAttachments.length > 0;
  const hasMalware = attachmentResult.malwareIndicators.length > 0;

  if (!hasSuspicious && !hasMalware) {
    return (
      <div className="flex flex-col items-center justify-center py-8 text-gray-500">
        <Paperclip className="w-10 h-10 mb-3 opacity-30" />
        <p className="text-sm">No suspicious attachments detected</p>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Suspicious attachments */}
      {hasSuspicious && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-3 flex items-center gap-1.5">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            Suspicious Attachments ({attachmentResult.suspiciousAttachments.length})
          </h4>
          <div className="space-y-3">
            {attachmentResult.suspiciousAttachments.map((att, i) => (
              <div
                key={i}
                className="bg-gray-800 border border-red-500/30 rounded-lg px-4 py-3"
              >
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    {fileIcon(att.filename)}
                    <span className="text-sm font-medium text-gray-200 font-mono">
                      {att.filename}
                    </span>
                  </div>
                  <span
                    className={`text-xs font-semibold px-2 py-0.5 rounded-full ${
                      att.riskScore >= 70
                        ? 'bg-red-500/20 text-red-400'
                        : 'bg-yellow-500/20 text-yellow-400'
                    }`}
                  >
                    Risk: {att.riskScore}
                  </span>
                </div>
                {att.reasons.length > 0 && (
                  <ul className="space-y-1 mt-2">
                    {att.reasons.map((r, j) => (
                      <li key={j} className="text-xs text-gray-400 flex items-start gap-1.5">
                        <span className="inline-block w-1.5 h-1.5 rounded-full bg-red-500 mt-1 shrink-0" />
                        {r}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Malware indicators */}
      {hasMalware && (
        <div>
          <h4 className="text-sm font-semibold text-gray-300 mb-2 flex items-center gap-1.5">
            <ShieldAlert className="w-4 h-4 text-red-500" />
            Malware Indicators
          </h4>
          <ul className="space-y-1.5">
            {attachmentResult.malwareIndicators.map((ind, i) => (
              <li
                key={i}
                className="bg-red-500/10 border border-red-500/20 rounded px-3 py-1.5 text-sm text-red-300"
              >
                {ind}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
