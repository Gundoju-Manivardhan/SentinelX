import React, { useState } from 'react';
import { Shield, AlertTriangle, Loader2, X } from 'lucide-react';
import EmailAnalysisForm from '../components/EmailAnalysisForm';
import AnalysisResults from '../components/AnalysisResults';
import type { AnalysisResult, EmailData } from '../types';

const API_BASE = 'http://localhost:3001';

type PageState =
  | { status: 'idle' }
  | { status: 'loading' }
  | { status: 'result'; data: AnalysisResult }
  | { status: 'error'; message: string };

export default function EmailChecker() {
  const [state, setState] = useState<PageState>({ status: 'idle' });

  async function handleSubmit(emailData: EmailData) {
    setState({ status: 'loading' });
    try {
      const res = await fetch(`${API_BASE}/api/email/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(emailData),
      });
      if (!res.ok) {
        const errBody = await res.json().catch(() => ({}));
        throw new Error((errBody as { error?: string }).error ?? `Server error: ${res.status}`);
      }
      const data = (await res.json()) as AnalysisResult;
      setState({ status: 'result', data });
    } catch (err) {
      setState({
        status: 'error',
        message: err instanceof Error ? err.message : 'Unknown error occurred',
      });
    }
  }

  function reset() {
    setState({ status: 'idle' });
  }

  return (
    <div className="max-w-4xl mx-auto px-4 py-8">
      <div className="mb-8">
        <div className="flex items-center gap-3 mb-2">
          <div className="flex items-center justify-center w-10 h-10 rounded-xl bg-indigo-600/20 border border-indigo-500/30">
            <Shield className="w-5 h-5 text-indigo-400" />
          </div>
          <h1 className="text-2xl font-bold text-white">Email Phishing Detector</h1>
        </div>
        <p className="text-gray-400 text-sm ml-[52px]">
          Paste a raw email or fill in the details to detect phishing attempts using AI-powered analysis.
        </p>
      </div>

      {/* Error toast */}
      {state.status === 'error' && (
        <div className="flex items-start gap-3 bg-red-500/10 border border-red-500/30 rounded-xl px-4 py-3 mb-6">
          <AlertTriangle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
          <div className="flex-1">
            <p className="text-sm font-semibold text-red-300">Analysis Failed</p>
            <p className="text-xs text-red-400 mt-0.5">{state.message}</p>
          </div>
          <button onClick={reset} className="text-red-400 hover:text-red-300">
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Form card */}
      {(state.status === 'idle' || state.status === 'loading' || state.status === 'error') && (
        <div className="bg-gray-900 border border-gray-800 rounded-2xl p-6">
          <EmailAnalysisForm
            onSubmit={handleSubmit}
            isLoading={state.status === 'loading'}
          />
        </div>
      )}

      {/* Loading state */}
      {state.status === 'loading' && (
        <div className="flex flex-col items-center justify-center py-16 gap-4">
          <div className="relative">
            <div className="w-16 h-16 rounded-full border-4 border-indigo-900 border-t-indigo-500 animate-spin" />
            <Shield className="absolute inset-0 m-auto w-6 h-6 text-indigo-400" />
          </div>
          <p className="text-gray-400 text-sm font-medium">Analyzing email…</p>
          <p className="text-gray-600 text-xs">Running AI phishing detection</p>
        </div>
      )}

      {/* Results */}
      {state.status === 'result' && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-lg font-semibold text-white">Analysis Results</h2>
            <button
              onClick={reset}
              className="flex items-center gap-1.5 text-sm text-gray-400 hover:text-white border border-gray-700 hover:border-gray-500 px-3 py-1.5 rounded-lg transition-colors"
            >
              <X className="w-3.5 h-3.5" />
              New Analysis
            </button>
          </div>
          <AnalysisResults result={state.data} analysisId={state.data.id} />
        </div>
      )}
    </div>
  );
}
