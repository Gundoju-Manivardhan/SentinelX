import React, { useState } from 'react';
import { ThumbsUp, ThumbsDown, CheckCircle, Loader2 } from 'lucide-react';

const API_BASE = 'http://localhost:3001';

interface Props {
  analysisId: number;
}

export default function FeedbackForm({ analysisId }: Props) {
  const [selected, setSelected] = useState<'phishing' | 'safe' | null>(null);
  const [note, setNote] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setLoading(true);
    setError('');
    try {
      const res = await fetch(`${API_BASE}/api/feedback`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          analysisId,
          isPhishing: selected === 'phishing',
          note: note.trim() || undefined,
        }),
      });
      if (!res.ok) throw new Error('Failed to submit feedback');
      setSubmitted(true);
    } catch {
      setError('Could not submit feedback. Please try again.');
    } finally {
      setLoading(false);
    }
  }

  if (submitted) {
    return (
      <div className="flex flex-col items-center justify-center py-6 gap-2 text-green-400">
        <CheckCircle className="w-8 h-8" />
        <p className="text-sm font-semibold">Thank you for your feedback!</p>
        <p className="text-xs text-gray-400">Your input helps improve detection accuracy.</p>
      </div>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <p className="text-sm font-medium text-gray-300">Was this analysis correct?</p>
      <div className="flex gap-3">
        <button
          type="button"
          onClick={() => setSelected('phishing')}
          className={`flex items-center gap-2 px-4 py-2.5 rounded-lg border text-sm font-medium transition-colors ${
            selected === 'phishing'
              ? 'bg-red-500/20 border-red-500/60 text-red-300'
              : 'bg-gray-800 border-gray-700 text-gray-400 hover:border-red-500/40 hover:text-red-300'
          }`}
        >
          <ThumbsDown className="w-4 h-4" />
          Yes, it&apos;s phishing
        </button>
        <button
          type="button"
          onClick={() => setSelected('safe')}
          className={`flex items-center gap-2 px-4 py-2.5 rounded-lg border text-sm font-medium transition-colors ${
            selected === 'safe'
              ? 'bg-green-500/20 border-green-500/60 text-green-300'
              : 'bg-gray-800 border-gray-700 text-gray-400 hover:border-green-500/40 hover:text-green-300'
          }`}
        >
          <ThumbsUp className="w-4 h-4" />
          No, it&apos;s safe
        </button>
      </div>

      <div>
        <label className="block text-xs text-gray-400 mb-1">Additional notes (optional)</label>
        <textarea
          value={note}
          onChange={(e) => setNote(e.target.value)}
          rows={2}
          className="w-full bg-gray-800 border border-gray-700 rounded-lg px-3 py-2 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 resize-none"
          placeholder="Any additional context…"
        />
      </div>

      {error && <p className="text-red-400 text-xs">{error}</p>}

      <button
        type="submit"
        disabled={!selected || loading}
        className="flex items-center gap-2 px-5 py-2 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 disabled:cursor-not-allowed text-white text-sm font-semibold rounded-lg transition-colors"
      >
        {loading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
        Submit Feedback
      </button>
    </form>
  );
}
