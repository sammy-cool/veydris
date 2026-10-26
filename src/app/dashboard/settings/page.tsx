"use client";

import React, { useState } from "react";
import {
  Key,
  Webhook,
  Users,
  Shield,
  Copy,
  Check,
  Plus,
  Trash2,
  CheckCircle2,
  Lock,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";

export default function SettingsPage() {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [testWebhookSuccess, setTestWebhookSuccess] = useState(false);

  const [apiKeys, setApiKeys] = useState([
    { id: "1", name: "CI/CD GitHub Action Runner", prefix: "vyd_live_9a7f...", createdAt: "Oct 12, 2026", lastUsed: "10m ago" },
    { id: "2", name: "Production Kubernetes Ingress Probe", prefix: "vyd_live_4b2c...", createdAt: "Oct 20, 2026", lastUsed: "1h ago" },
  ]);

  const [webhookUrl, setWebhookUrl] = useState("https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX");

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleCreateKey = () => {
    const randomHex = Math.random().toString(16).substring(2, 8);
    const newKey = {
      id: Date.now().toString(),
      name: "New Security Auditor Token",
      prefix: `vyd_live_${randomHex}...`,
      createdAt: "Just now",
      lastUsed: "Never",
    };
    setApiKeys([newKey, ...apiKeys]);
  };

  const handleDeleteKey = (id: string) => {
    setApiKeys(apiKeys.filter((k) => k.id !== id));
  };

  const handleTestWebhook = () => {
    setTestWebhookSuccess(true);
    setTimeout(() => setTestWebhookSuccess(false), 3000);
  };

  return (
    <div className="flex flex-col min-h-screen">
      <TopHeader
        title="Settings & Workspace Integrations"
        description="Manage API access tokens, alerting webhooks, and team role permissions"
      />

      <div className="p-6 space-y-6 max-w-5xl">
        {/* Workspace Profile */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle>Workspace Profile &amp; Governance</CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">Core organization parameters</p>
            </div>
            <Badge variant="success">Community Open Source (0 CC)</Badge>
          </CardHeader>
          <CardContent className="p-5 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Organization Name</label>
                <input
                  type="text"
                  defaultValue="Veydris Security Operations"
                  className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                />
              </div>
              <div className="space-y-1.5">
                <label className="text-xs font-medium text-slate-300">Primary Domain</label>
                <input
                  type="text"
                  defaultValue="veydris.local"
                  className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                />
              </div>
            </div>
          </CardContent>
        </Card>

        {/* API Tokens */}
        <Card>
          <CardHeader className="flex items-center justify-between">
            <div>
              <CardTitle className="flex items-center gap-2">
                <Key className="w-4 h-4 text-brand-400" />
                API Access Tokens
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Use these tokens to trigger headless scans from GitHub Actions or GitLab CI.
              </p>
            </div>
            <Button size="sm" variant="primary" onClick={handleCreateKey} className="gap-1.5">
              <Plus className="w-4 h-4" />
              <span>Generate API Key</span>
            </Button>
          </CardHeader>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Token Identifier</th>
                  <th className="py-3 px-5">Key Prefix</th>
                  <th className="py-3 px-5">Created</th>
                  <th className="py-3 px-5">Last Used</th>
                  <th className="py-3 px-5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {apiKeys.map((key) => (
                  <tr key={key.id} className="hover:bg-navy-850/50 transition-colors">
                    <td className="py-3.5 px-5 font-semibold text-white">{key.name}</td>
                    <td className="py-3.5 px-5 font-mono text-slate-400">{key.prefix}</td>
                    <td className="py-3.5 px-5 text-slate-400">{key.createdAt}</td>
                    <td className="py-3.5 px-5 text-slate-400">{key.lastUsed}</td>
                    <td className="py-3.5 px-5 text-right flex items-center justify-end gap-2">
                      <button
                        onClick={() => handleCopy(key.id, key.prefix)}
                        className="text-slate-400 hover:text-white p-1 rounded hover:bg-navy-800 transition-colors"
                        title="Copy Key Prefix"
                      >
                        {copiedKey === key.id ? (
                          <Check className="w-4 h-4 text-emerald-400" />
                        ) : (
                          <Copy className="w-4 h-4" />
                        )}
                      </button>
                      <button
                        onClick={() => handleDeleteKey(key.id)}
                        className="text-red-400 hover:text-red-300 p-1 rounded hover:bg-navy-800 transition-colors"
                        title="Revoke Token"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>

        {/* Webhooks & Alerts */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Webhook className="w-4 h-4 text-amber-400" />
                Alerting &amp; Notification Webhooks
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Automatically dispatch payloads when CRITICAL or HIGH vulnerabilities are detected.
              </p>
            </div>
          </CardHeader>
          <CardContent className="p-5 space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Slack / Discord / Webhook Endpoint</label>
              <div className="flex gap-2">
                <input
                  type="url"
                  value={webhookUrl}
                  onChange={(e) => setWebhookUrl(e.target.value)}
                  className="flex-1 h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500 font-mono"
                />
                <Button size="sm" variant="secondary" onClick={handleTestWebhook}>
                  Send Test Ping
                </Button>
              </div>
              {testWebhookSuccess && (
                <div className="text-xs text-emerald-400 flex items-center gap-1.5 pt-1">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>Test webhook payload delivered with HTTP 200 OK!</span>
                </div>
              )}
            </div>
          </CardContent>
        </Card>

        {/* Team Members & Roles */}
        <Card>
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2">
                <Users className="w-4 h-4 text-blue-400" />
                SecOps Team Members &amp; RBAC
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">Configured roles and permissions</p>
            </div>
          </CardHeader>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Name &amp; Email</th>
                  <th className="py-3 px-5">Role Permission</th>
                  <th className="py-3 px-5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                <tr className="hover:bg-navy-850/50">
                  <td className="py-3.5 px-5">
                    <div className="font-semibold text-white">Security Admin</div>
                    <div className="text-[11px] text-slate-400">admin@veydris.local</div>
                  </td>
                  <td className="py-3.5 px-5">
                    <span className="px-2 py-0.5 rounded text-[10px] bg-brand-500/10 text-brand-400 border border-brand-500/20 font-semibold">
                      Owner / SecOps
                    </span>
                  </td>
                  <td className="py-3.5 px-5">
                    <Badge variant="success">Active</Badge>
                  </td>
                </tr>
                <tr className="hover:bg-navy-850/50">
                  <td className="py-3.5 px-5">
                    <div className="font-semibold text-white">DevOps CI Automation</div>
                    <div className="text-[11px] text-slate-400">ci-bot@veydris.local</div>
                  </td>
                  <td className="py-3.5 px-5">
                    <span className="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300 border border-slate-700">
                      Service Account
                    </span>
                  </td>
                  <td className="py-3.5 px-5">
                    <Badge variant="success">Active</Badge>
                  </td>
                </tr>
              </tbody>
            </table>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
