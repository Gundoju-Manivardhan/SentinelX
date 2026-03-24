import React from 'react';
import { Routes, Route, Navigate, NavLink } from 'react-router-dom';
import { Shield, Mail, BarChart2 } from 'lucide-react';
import EmailChecker from './frontend/pages/EmailChecker';
import Dashboard from './frontend/pages/Dashboard';

export default function App() {
  return (
    <div className="min-h-screen bg-gray-950 text-gray-100 flex flex-col">
      <nav className="bg-gray-900 border-b border-gray-800 sticky top-0 z-50">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
          <div className="flex items-center justify-between h-16">
            <div className="flex items-center gap-2">
              <div className="flex items-center justify-center w-8 h-8 rounded-lg bg-indigo-600">
                <Shield className="w-5 h-5 text-white" />
              </div>
              <span className="text-lg font-bold text-white tracking-tight">
                Sentinel<span className="text-indigo-400">X</span>
              </span>
            </div>
            <div className="flex items-center gap-1">
              <NavLink
                to="/email-checker"
                className={({ isActive }) =>
                  `flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-indigo-600 text-white'
                      : 'text-gray-400 hover:text-white hover:bg-gray-800'
                  }`
                }
              >
                <Mail className="w-4 h-4" />
                Email Checker
              </NavLink>
              <NavLink
                to="/dashboard"
                className={({ isActive }) =>
                  `flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-indigo-600 text-white'
                      : 'text-gray-400 hover:text-white hover:bg-gray-800'
                  }`
                }
              >
                <BarChart2 className="w-4 h-4" />
                Dashboard
              </NavLink>
            </div>
          </div>
        </div>
      </nav>

      <main className="flex-1">
        <Routes>
          <Route path="/" element={<Navigate to="/email-checker" replace />} />
          <Route path="/email-checker" element={<EmailChecker />} />
          <Route path="/dashboard" element={<Dashboard />} />
        </Routes>
      </main>

      <footer className="bg-gray-900 border-t border-gray-800 py-4">
        <div className="max-w-7xl mx-auto px-4 text-center text-gray-500 text-xs">
          SentinelX — AI-powered email phishing detection
        </div>
      </footer>
    </div>
  );
}
