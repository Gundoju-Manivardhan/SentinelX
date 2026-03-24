import React, { useEffect, useState, useCallback } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
} from 'recharts';
import {
  BarChart2,
  Shield,
  AlertTriangle,
  CheckCircle,
  RefreshCw,
  Loader2,
} from 'lucide-react';
import type { RecentAnalysis, ThreatStats, FeedbackStats, RiskLevel } from '../types';

const API_BASE = 'http://localhost:3001';

const RISK_COLOR: Record<string, string> = {
  safe: '#22c55e',
  low: '#a3e635',
  medium: '#eab308',
  high: '#f97316',
  critical: '#ef4444',
};

const RISK_BADGE: Record<string, string> = {
  safe: 'bg-green-500/15 text-green-300',
  low: 'bg-lime-500/15 text-lime-300',
  medium: 'bg-yellow-500/15 text-yellow-300',
  high: 'bg-orange-500/15 text-orange-300',
  critical: 'bg-red-500/15 text-red-300',
};

interface DashboardData {
  stats: ThreatStats;
  feedback: FeedbackStats;
  recent: RecentAnalysis[];
}

export default function Dashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null);

  const fetchData = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [statsRes, feedbackRes, recentRes] = await Promise.all([
        fetch(`${API_BASE}/api/threats/stats`),
        fetch(`${API_BASE}/api/feedback/stats`),
        fetch(`${API_BASE}/api/email/analyses`),
      ]);

      const [stats, feedback, recentPayload] = await Promise.all([
        statsRes.ok ? statsRes.json() : Promise.resolve({ totalAnalyses: 0, phishingDetected: 0, safeEmails: 0, riskDistribution: {} }),
        feedbackRes.ok ? feedbackRes.json() : Promise.resolve({ total: 0, correct: 0, accuracy: 0 }),
        recentRes.ok ? recentRes.json() : Promise.resolve({ analyses: [] }),
      ]);

      setData({ stats, feedback, recent: recentPayload.analyses ?? [] });
      setLastRefresh(new Date());
    } catch {
      setError('Failed to load dashboard data. Make sure the backend is running.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 30_000);
    return () => clearInterval(interval);
  }, [fetchData]);

  const chartData = data
    ? Object.entries(data.stats.riskDistribution ?? {}).map(([level, count]) => ({
        level: level.charAt(0).toUpperCase() + level.slice(1),
        count,
        color: RISK_COLOR[level] ?? '#6366f1',
      }))
    : [];

  return (
    <div className="max-w-7xl mx-auto px-4 py-8">
      {/* Header */}
      <div className="flex items-center justify-between mb-8">
        <div className="flex items-center gap-3">
          <div className="flex items-center justify-center w-10 h-10 rounded-xl bg-purple-600/20 border border-purple-500/30">
            <BarChart2 className="w-5 h-5 text-purple-400" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white">Dashboard</h1>
            <p className="text-xs text-gray-500">
              {lastRefresh ? `Last updated ${lastRefresh.toLocaleTimeString()}` : 'Loading…'}
            </p>
          </div>
        </div>
        <button
          onClick={fetchData}
          disabled={loading}
          className="flex items-center gap-2 px-3 py-2 text-sm text-gray-400 hover:text-white border border-gray-700 hover:border-gray-500 rounded-lg transition-colors disabled:opacity-50"
        >
          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <RefreshCw className="w-4 h-4" />}
          Refresh
        </button>
      </div>

      {error && (
        <div className="bg-red-500/10 border border-red-500/30 rounded-xl px-4 py-3 mb-6 flex items-center gap-2 text-red-300 text-sm">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      )}

      {loading && !data ? (
        <div className="flex items-center justify-center py-24">
          <Loader2 className="w-8 h-8 text-indigo-400 animate-spin" />
        </div>
      ) : data ? (
        <div className="space-y-6">
          {/* Stat cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              label="Total Analyses"
              value={data.stats.totalAnalyses ?? 0}
              icon={<Shield className="w-5 h-5 text-indigo-400" />}
              color="border-indigo-500/30 bg-indigo-500/5"
            />
            <StatCard
              label="Phishing Detected"
              value={data.stats.phishingDetected ?? 0}
              icon={<AlertTriangle className="w-5 h-5 text-red-400" />}
              color="border-red-500/30 bg-red-500/5"
            />
            <StatCard
              label="Safe Emails"
              value={data.stats.safeEmails ?? 0}
              icon={<CheckCircle className="w-5 h-5 text-green-400" />}
              color="border-green-500/30 bg-green-500/5"
            />
            <StatCard
              label="Feedback Accuracy"
              value={`${((data.feedback.accuracy ?? 0) * 100).toFixed(1)}%`}
              icon={<BarChart2 className="w-5 h-5 text-purple-400" />}
              color="border-purple-500/30 bg-purple-500/5"
              subtitle={`${data.feedback.total} responses`}
            />
          </div>

          {/* Chart + recent */}
          <div className="grid grid-cols-1 lg:grid-cols-5 gap-6">
            {/* Bar chart */}
            <div className="lg:col-span-2 bg-gray-900 border border-gray-800 rounded-2xl p-5">
              <h2 className="text-sm font-semibold text-gray-300 mb-4">Risk Distribution</h2>
              {chartData.length > 0 ? (
                <ResponsiveContainer width="100%" height={220}>
                  <BarChart data={chartData} barCategoryGap="30%">
                    <XAxis
                      dataKey="level"
                      tick={{ fill: '#9ca3af', fontSize: 12 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <YAxis
                      tick={{ fill: '#9ca3af', fontSize: 11 }}
                      axisLine={false}
                      tickLine={false}
                      allowDecimals={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#111827',
                        border: '1px solid #374151',
                        borderRadius: '8px',
                        color: '#f9fafb',
                        fontSize: '13px',
                      }}
                      cursor={{ fill: 'rgba(99,102,241,0.08)' }}
                    />
                    <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                      {chartData.map((entry, i) => (
                        <Cell key={i} fill={entry.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              ) : (
                <div className="flex items-center justify-center h-[220px] text-gray-600 text-sm">
                  No data yet
                </div>
              )}
            </div>

            {/* Recent analyses */}
            <div className="lg:col-span-3 bg-gray-900 border border-gray-800 rounded-2xl p-5">
              <h2 className="text-sm font-semibold text-gray-300 mb-4">Recent Analyses</h2>
              {data.recent.length > 0 ? (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="text-xs text-gray-500 border-b border-gray-800">
                        <th className="text-left pb-2 pr-3 font-medium">From</th>
                        <th className="text-left pb-2 pr-3 font-medium">Subject</th>
                        <th className="text-left pb-2 pr-3 font-medium">Risk</th>
                        <th className="text-right pb-2 font-medium">Score</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recent.slice(0, 10).map((a) => (
                        <tr
                          key={a.id}
                          className="border-b border-gray-800/50 hover:bg-gray-800/30 transition-colors"
                        >
                          <td className="py-2.5 pr-3 text-gray-300 truncate max-w-[120px]">
                            {a.fromEmail}
                          </td>
                          <td className="py-2.5 pr-3 text-gray-400 truncate max-w-[160px]">
                            {a.subject || '(no subject)'}
                          </td>
                          <td className="py-2.5 pr-3">
                            <span
                              className={`text-xs px-2 py-0.5 rounded-full capitalize font-medium ${RISK_BADGE[a.riskLevel] ?? ''}`}
                            >
                              {a.riskLevel}
                            </span>
                          </td>
                          <td className="py-2.5 text-right font-mono text-gray-300">
                            {a.overallScore}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="flex items-center justify-center h-[220px] text-gray-600 text-sm">
                  No analyses yet
                </div>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function StatCard({
  label,
  value,
  icon,
  color,
  subtitle,
}: {
  label: string;
  value: number | string;
  icon: React.ReactNode;
  color: string;
  subtitle?: string;
}) {
  return (
    <div className={`bg-gray-900 border rounded-2xl p-5 ${color}`}>
      <div className="flex items-center justify-between mb-3">
        <p className="text-xs text-gray-400 font-medium uppercase tracking-wide">{label}</p>
        {icon}
      </div>
      <p className="text-3xl font-bold text-white">{value}</p>
      {subtitle && <p className="text-xs text-gray-500 mt-1">{subtitle}</p>}
    </div>
  );
}
