"use client";

import React, { useState, useEffect } from "react";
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
  RotateCcw,
  Database,
  AlertTriangle,
} from "lucide-react";
import { TopHeader } from "@/components/layout/TopHeader";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/Card";
import { Modal } from "@/components/ui/Modal";

interface TeamMember {
  id: string;
  name: string;
  email: string;
  role: string;
  roleBadge: string;
  status: "Active" | "Pending";
}

const defaultTeam: TeamMember[] = [
  { id: "1", name: "Security Admin", email: "admin@veydris.local", role: "Owner / SecOps", roleBadge: "bg-brand-500/10 text-brand-400 border-brand-500/20", status: "Active" },
  { id: "2", name: "DevOps CI Automation", email: "ci-bot@veydris.local", role: "Service Account", roleBadge: "bg-slate-800 text-slate-300 border-slate-700", status: "Active" },
  { id: "3", name: "Lead Security Researcher", email: "research@veydris.local", role: "Security Auditor", roleBadge: "bg-cyan-500/10 text-cyan-400 border-cyan-500/20", status: "Active" },
];

export default function SettingsPage() {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [testingWebhook, setTestingWebhook] = useState(false);
  const [webhookResult, setWebhookResult] = useState<{ success: boolean; message: string } | null>(null);
  const [seeding, setSeeding] = useState(false);
  const [seedResult, setSeedResult] = useState<string | null>(null);

  const [teamMembers, setTeamMembers] = useState<TeamMember[]>(defaultTeam);
  const [isInviteModalOpen, setIsInviteModalOpen] = useState(false);
  const [inviteName, setInviteName] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("Security Auditor");

  const [apiKeys, setApiKeys] = useState<any[]>([]);
  const [isKeysLoading, setIsKeysLoading] = useState(true);

  const [orgName, setOrgName] = useState("Veydris Security Operations");
  const [primaryDomain, setPrimaryDomain] = useState("veydris.local");
  const [isSavedOrg, setIsSavedOrg] = useState(false);

  const [webhookUrl, setWebhookUrl] = useState("https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX");
  const [newlyGeneratedToken, setNewlyGeneratedToken] = useState<{ name: string; token: string } | null>(null);
  const [copiedNewToken, setCopiedNewToken] = useState(false);

  const fetchKeys = async () => {
    try {
      setIsKeysLoading(true);
      const res = await fetch("/api/keys");
      const data = await res.json();
      setApiKeys(Array.isArray(data) ? data : []);
    } catch (err) {
      console.error("Failed to load API keys", err);
    } finally {
      setIsKeysLoading(false);
    }
  };

  useEffect(() => {
    fetchKeys();
    const savedOrg = localStorage.getItem("veydris_org_name");
    const savedDomain = localStorage.getItem("veydris_org_domain");
    const savedWebhook = localStorage.getItem("veydris_webhook_url");
    const savedTeam = localStorage.getItem("veydris_team_members");
    if (savedOrg) setOrgName(savedOrg);
    if (savedDomain) setPrimaryDomain(savedDomain);
    if (savedWebhook) setWebhookUrl(savedWebhook);
    if (savedTeam) {
      try {
        setTeamMembers(JSON.parse(savedTeam));
      } catch {}
    }
  }, []);

  const handleAddTeamMember = (e: React.FormEvent) => {
    e.preventDefault();
    if (!inviteName.trim() || !inviteEmail.trim()) return;

    let badgeClass = "bg-cyan-500/10 text-cyan-400 border-cyan-500/20";
    if (inviteRole.includes("Admin")) badgeClass = "bg-brand-500/10 text-brand-400 border-brand-500/20";
    if (inviteRole.includes("DevOps")) badgeClass = "bg-slate-800 text-slate-300 border-slate-700";

    const newMember: TeamMember = {
      id: `member_${Date.now()}`,
      name: inviteName.trim(),
      email: inviteEmail.trim(),
      role: inviteRole,
      roleBadge: badgeClass,
      status: "Active",
    };

    const updated = [...teamMembers, newMember];
    setTeamMembers(updated);
    try {
      localStorage.setItem("veydris_team_members", JSON.stringify(updated));
    } catch {}

    setInviteName("");
    setInviteEmail("");
    setIsInviteModalOpen(false);
  };

  const handleRemoveTeamMember = (id: string) => {
    if (id === "1") return; // Keep primary owner
    const updated = teamMembers.filter((m) => m.id !== id);
    setTeamMembers(updated);
    try {
      localStorage.setItem("veydris_team_members", JSON.stringify(updated));
    } catch {}
  };

  const handleSaveOrg = (e: React.FormEvent) => {
    e.preventDefault();
    localStorage.setItem("veydris_org_name", orgName);
    localStorage.setItem("veydris_org_domain", primaryDomain);
    setIsSavedOrg(true);
    setTimeout(() => setIsSavedOrg(false), 2500);
  };

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(id);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleCopyNewToken = (token: string) => {
    navigator.clipboard.writeText(token);
    setCopiedNewToken(true);
    setTimeout(() => setCopiedNewToken(false), 2500);
  };

  const handleCreateKey = async () => {
    try {
      const res = await fetch("/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "CI/CD Security Runner Token" }),
      });
      if (res.ok) {
        const data = await res.json();
        if (data.token) {
          setNewlyGeneratedToken({ name: data.name, token: data.token });
        }
        await fetchKeys();
      }
    } catch (err) {
      console.error("Failed to create key", err);
    }
  };

  const handleDeleteKey = async (id: string) => {
    if (!confirm("Are you sure you want to revoke this API token? Any active CI/CD pipelines using it will fail.")) {
      return;
    }
    try {
      const res = await fetch(`/api/keys?id=${id}`, { method: "DELETE" });
      if (res.ok) {
        await fetchKeys();
      }
    } catch (err) {
      console.error("Failed to delete key", err);
    }
  };

  const handleTestWebhook = async () => {
    setTestingWebhook(true);
    setWebhookResult(null);
    try {
      const res = await fetch("/api/webhook/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: webhookUrl }),
      });
      const data = await res.json();
      setWebhookResult({
        success: data.success,
        message: data.message || data.error || "Webhook test complete",
      });
    } catch (err: any) {
      setWebhookResult({
        success: false,
        message: `Network error: ${err.message}`,
      });
    } finally {
      setTestingWebhook(false);
      setTimeout(() => setWebhookResult(null), 6000);
    }
  };

  const handleReseed = async () => {
    if (!confirm("Are you sure you want to reset and re-seed the SQLite database with baseline telemetry?")) {
      return;
    }
    setSeeding(true);
    setSeedResult(null);
    try {
      const res = await fetch("/api/seed", { method: "POST" });
      const data = await res.json();
      if (res.ok && data.success) {
        setSeedResult(`Database successfully restored! (Targets: ${data.targetsCount}, Scans: ${data.scansCount}, Findings: ${data.findingsCount})`);
      } else {
        setSeedResult(`Error: ${data.error || "Failed to reset database"}`);
      }
    } catch (err: any) {
      setSeedResult(`Error: ${err.message}`);
    } finally {
      setSeeding(false);
    }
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
            <form onSubmit={handleSaveOrg} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Organization Name</label>
                  <input
                    type="text"
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300">Primary Domain</label>
                  <input
                    type="text"
                    value={primaryDomain}
                    onChange={(e) => setPrimaryDomain(e.target.value)}
                    className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
                  />
                </div>
              </div>
              <div className="flex items-center justify-between pt-1">
                <Button size="sm" variant="secondary" type="submit">
                  Save Organization Settings
                </Button>
                {isSavedOrg && (
                  <span className="text-xs text-emerald-400 flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Organization profile updated!
                  </span>
                )}
              </div>
            </form>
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
          {newlyGeneratedToken && (
            <div className="mx-5 mb-4 p-4 rounded-xl bg-emerald-950/40 border border-emerald-500/30 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-emerald-400 flex items-center gap-1.5">
                  <CheckCircle2 className="w-4 h-4" />
                  New API Token Generated: {newlyGeneratedToken.name}
                </span>
                <button
                  onClick={() => setNewlyGeneratedToken(null)}
                  className="text-slate-400 hover:text-white text-xs font-mono"
                >
                  Dismiss
                </button>
              </div>
              <p className="text-[11px] text-slate-300">
                Copy this secret token now. For security purposes, this secret will <strong>never be shown again</strong>.
              </p>
              <div className="flex items-center gap-2 pt-1">
                <code className="flex-1 px-3 py-2 rounded-lg bg-navy-950 border border-navy-800 text-xs font-mono text-emerald-300 truncate select-all">
                  {newlyGeneratedToken.token}
                </code>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => handleCopyNewToken(newlyGeneratedToken.token)}
                  className="gap-1.5 h-8 text-xs shrink-0"
                >
                  {copiedNewToken ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-300" />
                      <span>Copied!</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy Token</span>
                    </>
                  )}
                </Button>
              </div>
            </div>
          )}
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
                {isKeysLoading ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500">
                      Loading API tokens from database...
                    </td>
                  </tr>
                ) : apiKeys.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500">
                      No active API keys found. Click &quot;Generate API Key&quot; to issue a token.
                    </td>
                  </tr>
                ) : (
                  apiKeys.map((key) => (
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
                  ))
                )}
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
                  onChange={(e) => {
                    setWebhookUrl(e.target.value);
                    try {
                      localStorage.setItem("veydris_webhook_url", e.target.value);
                    } catch {}
                  }}
                  className="flex-1 h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500 font-mono"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={testingWebhook}
                  onClick={handleTestWebhook}
                  className="whitespace-nowrap"
                >
                  {testingWebhook ? "Pinging..." : "Send Test Ping"}
                </Button>
              </div>
              {webhookResult && (
                <div
                  className={`text-xs flex items-center gap-1.5 pt-1.5 p-2 rounded ${
                    webhookResult.success
                      ? "text-emerald-300 bg-emerald-950/30 border border-emerald-500/20"
                      : "text-amber-300 bg-amber-950/30 border border-amber-500/20"
                  }`}
                >
                  {webhookResult.success ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 text-amber-400 flex-shrink-0" />
                  )}
                  <span>{webhookResult.message}</span>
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
              <p className="text-xs text-slate-400 mt-0.5">Configured roles and access permissions</p>
            </div>
            <Button
              size="sm"
              variant="outline"
              onClick={() => setIsInviteModalOpen(true)}
              className="gap-1.5 text-xs"
            >
              <Plus className="w-3.5 h-3.5 text-brand-400" />
              Invite Member
            </Button>
          </CardHeader>
          <CardContent className="p-0 overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300">
              <thead className="bg-navy-950 text-slate-400 border-b border-navy-800 uppercase tracking-wider text-[10px]">
                <tr>
                  <th className="py-3 px-5">Name &amp; Email</th>
                  <th className="py-3 px-5">Role Permission</th>
                  <th className="py-3 px-5">Status</th>
                  <th className="py-3 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-navy-800">
                {teamMembers.map((member) => (
                  <tr key={member.id} className="hover:bg-navy-850/50">
                    <td className="py-3.5 px-5">
                      <div className="font-semibold text-white">{member.name}</div>
                      <div className="text-[11px] text-slate-400">{member.email}</div>
                    </td>
                    <td className="py-3.5 px-5">
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${member.roleBadge}`}>
                        {member.role}
                      </span>
                    </td>
                    <td className="py-3.5 px-5">
                      <Badge variant="success">{member.status}</Badge>
                    </td>
                    <td className="py-3.5 px-5 text-right">
                      {member.id !== "1" ? (
                        <button
                          onClick={() => handleRemoveTeamMember(member.id)}
                          className="text-slate-400 hover:text-red-400 p-1 rounded hover:bg-navy-800 transition-colors"
                          title="Remove Team Member"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      ) : (
                        <span className="text-[10px] text-slate-500 italic">Primary</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>

        {/* Invite Team Member Modal */}
        <Modal
          isOpen={isInviteModalOpen}
          onClose={() => setIsInviteModalOpen(false)}
          title="Invite SecOps Team Member"
          description="Grant team access with granular role-based security permissions."
        >
          <form onSubmit={handleAddTeamMember} className="space-y-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Full Name</label>
              <input
                type="text"
                required
                value={inviteName}
                onChange={(e) => setInviteName(e.target.value)}
                placeholder="e.g. Rachel Adams"
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Email Address</label>
              <input
                type="email"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="rachel@veydris.local"
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white placeholder-slate-500 focus:outline-none focus:border-brand-500"
              />
            </div>

            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Role &amp; Permission Level</label>
              <select
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value)}
                className="w-full h-10 px-3 rounded-lg bg-navy-950 border border-navy-800 text-xs text-white focus:outline-none focus:border-brand-500"
              >
                <option value="Security Auditor">Security Auditor (Read-only + Reports)</option>
                <option value="DevOps Engineer">DevOps Engineer (Target &amp; Scan Runner)</option>
                <option value="Security Admin">Security Admin (Full Management)</option>
              </select>
            </div>

            <div className="pt-2 flex items-center justify-end gap-2">
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setIsInviteModalOpen(false)}
              >
                Cancel
              </Button>
              <Button type="submit" variant="primary" size="sm">
                Add Team Member
              </Button>
            </div>
          </form>
        </Modal>

        {/* Database & Demo Telemetry Operations */}
        <Card className="border-navy-700 bg-navy-900/90">
          <CardHeader>
            <div>
              <CardTitle className="flex items-center gap-2 text-white">
                <Database className="w-4 h-4 text-brand-400" />
                SQLite Local Telemetry &amp; Database Maintenance
              </CardTitle>
              <p className="text-xs text-slate-400 mt-0.5">
                Manage local database state, restore baseline demo targets, and purge stale scan jobs.
              </p>
            </div>
            <Badge variant="warning">Zero CC / Local Storage</Badge>
          </CardHeader>
          <CardContent className="p-5 space-y-4">
            <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-lg bg-navy-950 border border-navy-800">
              <div className="space-y-1">
                <div className="text-xs font-semibold text-white flex items-center gap-2">
                  <RotateCcw className="w-3.5 h-3.5 text-brand-400" />
                  Reset &amp; Re-seed Baseline Telemetry
                </div>
                <p className="text-xs text-slate-400 max-w-lg">
                  Cleans all current scan records and reloads pristine OWASP Top 10 findings, production targets, and compliance scorecards into SQLite.
                </p>
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={seeding}
                onClick={handleReseed}
                className="whitespace-nowrap"
              >
                {seeding ? (
                  <>
                    <RotateCcw className="w-3.5 h-3.5 mr-1.5 animate-spin" />
                    Re-seeding...
                  </>
                ) : (
                  <>
                    <RotateCcw className="w-3.5 h-3.5 mr-1.5" />
                    Re-seed Demo Data
                  </>
                )}
              </Button>
            </div>

            {seedResult && (
              <div
                className={`p-3 rounded-lg text-xs flex items-center gap-2 ${
                  seedResult.startsWith("Error")
                    ? "bg-red-950/40 text-red-300 border border-red-500/30"
                    : "bg-emerald-950/40 text-emerald-300 border border-emerald-500/30"
                }`}
              >
                {seedResult.startsWith("Error") ? (
                  <AlertTriangle className="w-4 h-4 flex-shrink-0 text-red-400" />
                ) : (
                  <CheckCircle2 className="w-4 h-4 flex-shrink-0 text-emerald-400" />
                )}
                <span>{seedResult}</span>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
