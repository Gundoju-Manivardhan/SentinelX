import React, { useState } from 'react';
import { Mail, FileText, Loader2 } from 'lucide-react';
import type { EmailData } from '../types';

interface Props {
  onSubmit: (data: EmailData) => void;
  isLoading: boolean;
}

export default function EmailAnalysisForm({ onSubmit, isLoading }: Props) {
  const [mode, setMode] = useState<'raw' | 'manual'>('raw');
  const [rawEmail, setRawEmail] = useState('');
  const [from, setFrom] = useState('');
  const [subject, setSubject] = useState('');
  const [headers, setHeaders] = useState('');
  const [body, setBody] = useState('');
  const [error, setError] = useState('');

  function validate(): boolean {
    setError('');
    if (mode === 'raw') {
      if (!rawEmail.trim()) {
        setError('Please paste the raw email content.');
        return false;
      }
    } else {
      if (!from.trim()) {
        setError('From address is required.');
        return false;
      }
      if (!body.trim()) {
        setError('Email body is required.');
        return false;
      }
    }
    return true;
  }

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!validate()) return;
    if (mode === 'raw') {
      onSubmit({ rawEmail });
    } else {
      onSubmit({ from, subject, headers, body });
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-6">
      {/* Mode toggle */}
      <div className="flex rounded-lg overflow-hidden border border-gray-700 w-fit">
        <button
          type="button"
          onClick={() => setMode('raw')}
          className={`flex items-center gap-2 px-4 py-2 text-sm font-medium transition-colors ${
            mode === 'raw'
              ? 'bg-indigo-600 text-white'
              : 'bg-gray-800 text-gray-400 hover:text-white'
          }`}
        >
          <FileText className="w-4 h-4" />
          Paste Raw Email
        </button>
        <button
          type="button"
          onClick={() => setMode('manual')}
          className={`flex items-center gap-2 px-4 py-2 text-sm font-medium transition-colors ${
            mode === 'manual'
              ? 'bg-indigo-600 text-white'
              : 'bg-gray-800 text-gray-400 hover:text-white'
          }`}
        >
          <Mail className="w-4 h-4" />
          Manual Entry
        </button>
      </div>

      {mode === 'raw' ? (
        <div>
          <label className="block text-sm font-medium text-gray-300 mb-2">
            Raw Email (headers + body)
          </label>
          <textarea
            value={rawEmail}
            onChange={(e) => setRawEmail(e.target.value)}
            rows={14}
            className="w-full bg-gray-800 border border-gray-700 rounded-lg px-4 py-3 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-transparent resize-y font-mono"
            placeholder={`Paste the full raw email here, e.g.:\n\nReturn-Path: <sender@example.com>\nFrom: Sender <sender@example.com>\nTo: you@example.com\nSubject: Urgent action required\n\nDear User,\n\nYour account needs immediate attention...`}
            disabled={isLoading}
          />
        </div>
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                From <span className="text-red-400">*</span>
              </label>
              <input
                type="text"
                value={from}
                onChange={(e) => setFrom(e.target.value)}
                className="w-full bg-gray-800 border border-gray-700 rounded-lg px-4 py-2.5 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-transparent"
                placeholder="sender@example.com"
                disabled={isLoading}
              />
            </div>
            <div>
              <label className="block text-sm font-medium text-gray-300 mb-2">
                Subject
              </label>
              <input
                type="text"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                className="w-full bg-gray-800 border border-gray-700 rounded-lg px-4 py-2.5 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-transparent"
                placeholder="Email subject"
                disabled={isLoading}
              />
            </div>
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Headers
            </label>
            <textarea
              value={headers}
              onChange={(e) => setHeaders(e.target.value)}
              rows={4}
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-4 py-3 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-transparent resize-y font-mono"
              placeholder="Received: from ...\nX-Spam-Status: ..."
              disabled={isLoading}
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-gray-300 mb-2">
              Body <span className="text-red-400">*</span>
            </label>
            <textarea
              value={body}
              onChange={(e) => setBody(e.target.value)}
              rows={8}
              className="w-full bg-gray-800 border border-gray-700 rounded-lg px-4 py-3 text-sm text-gray-100 placeholder-gray-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:border-transparent resize-y"
              placeholder="Email body content..."
              disabled={isLoading}
            />
          </div>
        </div>
      )}

      {error && (
        <p className="text-red-400 text-sm flex items-center gap-1.5">
          <span className="inline-block w-1.5 h-1.5 rounded-full bg-red-400" />
          {error}
        </p>
      )}

      <button
        type="submit"
        disabled={isLoading}
        className="flex items-center justify-center gap-2 w-full sm:w-auto px-8 py-3 bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 disabled:cursor-not-allowed text-white font-semibold rounded-lg transition-colors"
      >
        {isLoading ? (
          <>
            <Loader2 className="w-4 h-4 animate-spin" />
            Analyzing…
          </>
        ) : (
          <>
            <Mail className="w-4 h-4" />
            Analyze Email
          </>
        )}
      </button>
    </form>
  );
}
