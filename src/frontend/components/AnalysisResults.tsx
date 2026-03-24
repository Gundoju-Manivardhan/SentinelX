import React, { useState } from 'react';
import {
  Shield,
  ChevronDown,
  ChevronUp,
  CheckCircle,
  XCircle,
  Lock,
  FileText,
  Paperclip,
  Users,
  MessageSquare,
} from 'lucide-react';
import ThreatSeverityGauge from './ThreatSeverityGauge';
import HeaderAnalysis from './HeaderAnalysis';
import BodyAnalysis from './BodyAnalysis';
import AttachmentAnalyzer from './AttachmentAnalyzer';
import ReputationScore from './ReputationScore';
import FeedbackForm from './FeedbackForm';
import type { AnalysisResult } from '../types';

interface Props {
  result: AnalysisResult;
  analysisId: number;
}

const RISK_STYLES: Record<string, { bg: string; border: string; text: string; badge: string }> = {
  safe: {
    bg: 'bg-green-500/5',
    border: 'border-green-500/30',
    text: 'text-green-400',
    badge: 'bg-green-500/20 text-green-300 border-green-500/40',
  },
  low: {
    bg: 'bg-lime-500/5',
    border: 'border-lime-500/30',
    text: 'text-lime-400',
    badge: 'bg-lime-500/20 text-lime-300 border-lime-500/40',
  },
  medium: {
    bg: 'bg-yellow-500/5',
    border: 'border-yellow-500/30',
    text: 'text-yellow-400',
    badge: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
  },
  high: {
    bg: 'bg-orange-500/5',
    border: 'border-orange-500/30',
    text: 'text-orange-400',
    badge: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
  },
  critical: {
    bg: 'bg-red-500/5',
    border: 'border-red-500/30',
    text: 'text-red-400',
    badge: 'bg-red-500/20 text-red-300 border-red-500/40',
  },
};

type SectionKey = 'auth' | 'header' | 'body' | 'attachments' | 'reputation' | 'feedback';

function Section({
  id,
  title,
  icon,
  open,
  onToggle,
  children,
}: {
  id: SectionKey;
  title: string;
  icon: React.ReactNode;
  open: boolean;
  onToggle: () => void;
  children: React.ReactNode;
}) {
  return (
    <div className="bg-gray-900 border border-gray-800 rounded-xl overflow-hidden">
      <button
        onClick={onToggle}
        className="w-full flex items-center justify-between px-5 py-4 hover:bg-gray-800/50 transition-colors"
      >
        <div className="flex items-center gap-2 text-sm font-semibold text-gray-200">
          {icon}
          {title}
        </div>
        {open ? (
          <ChevronUp className="w-4 h-4 text-gray-400" />
        ) : (
          <ChevronDown className="w-4 h-4 text-gray-400" />
        )}
      </button>
      {open && <div className="px-5 pb-5 pt-1 border-t border-gray-800">{children}</div>}
    </div>
  );
}

function AuthRow({ label, result, explanation }: { label: string; result: string; explanation: string }) {
  const pass = result === 'pass';
  return (
    <div className="flex items-start gap-3 bg-gray-800 rounded-lg px-3 py-2.5">
      {pass ? (
        <CheckCircle className="w-4 h-4 text-green-400 mt-0.5 shrink-0" />
      ) : (
        <XCircle className="w-4 h-4 text-red-400 mt-0.5 shrink-0" />
      )}
      <div>
        <div className="flex items-center gap-2">
          <span className="text-sm font-semibold text-gray-200">{label}</span>
          <span
            className={`text-xs px-1.5 py-0.5 rounded font-mono uppercase ${
              pass ? 'bg-green-500/15 text-green-300' : 'bg-red-500/15 text-red-300'
            }`}
          >
            {result}
          </span>
        </div>
        <p className="text-xs text-gray-400 mt-0.5">{explanation}</p>
      </div>
    </div>
  );
}

export default function AnalysisResults({ result, analysisId }: Props) {
  const styles = RISK_STYLES[result.riskLevel] ?? RISK_STYLES['medium'];
  const [open, setOpen] = useState<Set<SectionKey>>(new Set(['auth', 'header', 'body']));

  function toggle(key: SectionKey) {
    setOpen((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  const hasSuspiciousAttachments =
    result.attachments.suspiciousAttachments.length > 0 ||
    result.attachments.malwareIndicators.length > 0;

  return (
    <div className="space-y-5">
      {/* Hero card */}
      <div className={`rounded-xl border ${styles.border} ${styles.bg} p-6`}>
        <div className="flex flex-col sm:flex-row items-center sm:items-start gap-6">
          <ThreatSeverityGauge score={result.overallScore} riskLevel={result.riskLevel} />
          <div className="flex-1 space-y-3 text-center sm:text-left">
            <div className="flex flex-wrap items-center justify-center sm:justify-start gap-3">
              <span
                className={`text-lg font-bold capitalize px-3 py-1 rounded-full border ${styles.badge}`}
              >
                {result.riskLevel} Risk
              </span>
              <span className="text-sm text-gray-400">
                Confidence:{' '}
                <span className="text-white font-semibold">{result.confidence}%</span>
              </span>
            </div>
            <p className="text-sm text-gray-300 leading-relaxed">{result.recommendation}</p>

            {/* Breakdown bars */}
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 pt-1">
              {Object.entries(result.breakdown).map(([key, val]) => (
                <div key={key} className="text-center">
                  <p className="text-xs text-gray-500 capitalize mb-1">{key}</p>
                  <div className="h-1.5 bg-gray-700 rounded-full overflow-hidden">
                    <div
                      className="h-full bg-indigo-500 rounded-full"
                      style={{ width: `${Math.min(100, val)}%` }}
                    />
                  </div>
                  <p className="text-xs text-gray-400 mt-0.5 font-mono">{val}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Authentication */}
      <Section
        id="auth"
        title="Authentication (SPF / DKIM / DMARC)"
        icon={<Lock className="w-4 h-4 text-indigo-400" />}
        open={open.has('auth')}
        onToggle={() => toggle('auth')}
      >
        <div className="space-y-2 mt-3">
          <AuthRow label="SPF" result={result.authentication.spf.result} explanation={result.authentication.spf.explanation} />
          <AuthRow label="DKIM" result={result.authentication.dkim.result} explanation={result.authentication.dkim.explanation} />
          <AuthRow label="DMARC" result={result.authentication.dmarc.result} explanation={result.authentication.dmarc.explanation} />
        </div>
      </Section>

      {/* Header analysis */}
      <Section
        id="header"
        title="Header Analysis"
        icon={<Shield className="w-4 h-4 text-yellow-400" />}
        open={open.has('header')}
        onToggle={() => toggle('header')}
      >
        <div className="mt-3">
          <HeaderAnalysis headerResult={result.header} />
        </div>
      </Section>

      {/* Body analysis */}
      <Section
        id="body"
        title="Body Analysis"
        icon={<FileText className="w-4 h-4 text-purple-400" />}
        open={open.has('body')}
        onToggle={() => toggle('body')}
      >
        <div className="mt-3">
          <BodyAnalysis bodyResult={result.body} />
        </div>
      </Section>

      {/* Attachments */}
      <Section
        id="attachments"
        title={`Attachments${hasSuspiciousAttachments ? ' ⚠' : ''}`}
        icon={<Paperclip className="w-4 h-4 text-orange-400" />}
        open={open.has('attachments')}
        onToggle={() => toggle('attachments')}
      >
        <div className="mt-3">
          <AttachmentAnalyzer attachmentResult={result.attachments} />
        </div>
      </Section>

      {/* Reputation */}
      <Section
        id="reputation"
        title="Sender & Domain Reputation"
        icon={<Users className="w-4 h-4 text-blue-400" />}
        open={open.has('reputation')}
        onToggle={() => toggle('reputation')}
      >
        <div className="mt-3">
          <ReputationScore
            senderRep={result.senderReputation}
            domainRep={result.domainReputation}
          />
        </div>
      </Section>

      {/* Feedback */}
      <Section
        id="feedback"
        title="Provide Feedback"
        icon={<MessageSquare className="w-4 h-4 text-green-400" />}
        open={open.has('feedback')}
        onToggle={() => toggle('feedback')}
      >
        <div className="mt-3">
          <FeedbackForm analysisId={analysisId} />
        </div>
      </Section>
    </div>
  );
}
