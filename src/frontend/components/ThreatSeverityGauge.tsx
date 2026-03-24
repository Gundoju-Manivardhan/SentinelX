import React from 'react';
import { PieChart, Pie, Cell, ResponsiveContainer } from 'recharts';

interface Props {
  score: number;
  riskLevel: string;
}

const RISK_COLORS: Record<string, string> = {
  safe: '#22c55e',
  low: '#a3e635',
  medium: '#eab308',
  high: '#f97316',
  critical: '#ef4444',
};

function getColor(score: number): string {
  if (score <= 20) return '#22c55e';
  if (score <= 40) return '#a3e635';
  if (score <= 60) return '#eab308';
  if (score <= 80) return '#f97316';
  return '#ef4444';
}

function getRiskLabel(score: number): string {
  if (score <= 20) return 'Safe';
  if (score <= 40) return 'Low Risk';
  if (score <= 60) return 'Medium Risk';
  if (score <= 80) return 'High Risk';
  return 'Critical';
}

export default function ThreatSeverityGauge({ score, riskLevel }: Props) {
  const clampedScore = Math.max(0, Math.min(100, score));
  const color = RISK_COLORS[riskLevel] ?? getColor(clampedScore);
  const label = getRiskLabel(clampedScore);

  // Semicircle gauge via SVG arc
  const radius = 70;
  const cx = 90;
  const cy = 90;
  const startAngle = Math.PI; // left
  const endAngle = 0;        // right
  const totalAngle = Math.PI;
  const fillAngle = startAngle - (clampedScore / 100) * totalAngle;

  function polarToCartesian(angle: number) {
    return {
      x: cx + radius * Math.cos(angle),
      y: cy - radius * Math.sin(angle),
    };
  }

  const bgStart = polarToCartesian(startAngle);
  const bgEnd = polarToCartesian(endAngle);
  const fillEnd = polarToCartesian(fillAngle);

  const bgPath = `M ${bgStart.x} ${bgStart.y} A ${radius} ${radius} 0 0 1 ${bgEnd.x} ${bgEnd.y}`;
  const fillPath = `M ${bgStart.x} ${bgStart.y} A ${radius} ${radius} 0 0 1 ${fillEnd.x} ${fillEnd.y}`;

  return (
    <div className="flex flex-col items-center">
      <svg width="180" height="110" viewBox="0 0 180 110">
        {/* Background arc */}
        <path
          d={bgPath}
          fill="none"
          stroke="#374151"
          strokeWidth="14"
          strokeLinecap="round"
        />
        {/* Fill arc */}
        {clampedScore > 0 && (
          <path
            d={fillPath}
            fill="none"
            stroke={color}
            strokeWidth="14"
            strokeLinecap="round"
            style={{ transition: 'all 0.6s ease' }}
          />
        )}
        {/* Score text */}
        <text
          x={cx}
          y={cy - 4}
          textAnchor="middle"
          dominantBaseline="middle"
          fontSize="26"
          fontWeight="700"
          fill="white"
        >
          {clampedScore}
        </text>
        <text
          x={cx}
          y={cy + 22}
          textAnchor="middle"
          dominantBaseline="middle"
          fontSize="11"
          fill="#9ca3af"
        >
          / 100
        </text>
      </svg>
      <span
        className="text-sm font-semibold mt-1 px-3 py-0.5 rounded-full"
        style={{ color, backgroundColor: `${color}22` }}
      >
        {label}
      </span>
    </div>
  );
}
