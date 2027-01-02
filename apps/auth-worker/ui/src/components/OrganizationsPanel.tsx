import { Building2, Check, Mail, Plus, Trash2, UserPlus, Users } from "lucide-react";
import { type FormEvent, useCallback, useEffect, useState } from "react";
import { extractApiError, postAuthJson } from "../lib/api.js";

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
}

interface OrgMember {
  id: string;
  userId: string;
  role: string;
  user?: { id: string; name?: string; email?: string };
}

interface OrgInvitation {
  id: string;
  email: string;
  role: string;
  status: string;
}

interface OrganizationsPanelProps {
  activeOrganizationId: string | null;
  currentUserId: string;
  onSessionChange: () => Promise<void>;
  onOrgsLoaded?: (orgs: OrganizationSummary[]) => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function slugify(value: string): string {
  return value
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 48);
}

/**
 * Self-service Multi-Tenant Organizations & Workspace Switcher UI.
 * Shown automatically when `ORGANIZATIONS_ENABLED="true"`.
 */
export function OrganizationsPanel({
  activeOrganizationId,
  currentUserId,
  onSessionChange,
  onOrgsLoaded,
  onToast,
}: OrganizationsPanelProps) {
  const [orgs, setOrgs] = useState<OrganizationSummary[]>([]);
  const [members, setMembers] = useState<OrgMember[]>([]);
  const [invitations, setInvitations] = useState<OrgInvitation[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  const [createOpen, setCreateOpen] = useState(false);
  const [orgName, setOrgName] = useState("");
  const [orgSlug, setOrgSlug] = useState("");
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<"member" | "admin">("member");
  const [pendingInviteId, setPendingInviteId] = useState<string | null>(() => {
    const id = new URLSearchParams(window.location.search).get("invitation");
    return id?.trim() || null;
  });

  const loadOrgs = useCallback(async () => {
    try {
      const res = await fetch("/api/auth/organization/list", { credentials: "include" });
      if (!res.ok) return;
      const list = (await res.json().catch(() => [])) as OrganizationSummary[];
      const safeList = Array.isArray(list) ? list : [];
      setOrgs(safeList);
      onOrgsLoaded?.(safeList);
    } finally {
      setLoading(false);
    }
  }, [onOrgsLoaded]);

  const loadActiveDetails = useCallback(async () => {
    if (!activeOrganizationId) {
      setMembers([]);
      setInvitations([]);
      return;
    }
    const res = await fetch(
      `/api/auth/organization/get-full-organization?organizationId=${encodeURIComponent(activeOrganizationId)}`,
      { credentials: "include" },
    ).catch(() => null);
    if (!res?.ok) return;
    const data = (await res.json().catch(() => ({}))) as {
      members?: OrgMember[];
      invitations?: OrgInvitation[];
    };
    setMembers(Array.isArray(data.members) ? data.members : []);
    setInvitations(
      Array.isArray(data.invitations)
        ? data.invitations.filter((inv) => inv.status === "pending")
        : [],
    );
  }, [activeOrganizationId]);

  useEffect(() => {
    void loadOrgs();
  }, [loadOrgs]);

  useEffect(() => {
    void loadActiveDetails();
  }, [loadActiveDetails]);

  const handleAcceptInvite = async () => {
    if (!pendingInviteId) return;
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/organization/accept-invitation", {
        invitationId: pendingInviteId,
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to accept invitation."));
        return;
      }
      setPendingInviteId(null);
      window.history.replaceState({}, "", window.location.pathname);
      onToast("success", "Joined organization.");
      await loadOrgs();
      await onSessionChange();
    } finally {
      setBusy(false);
    }
  };

  const handleCreateOrg = async (e: FormEvent) => {
    e.preventDefault();
    const name = orgName.trim();
    const slug = (orgSlug.trim() || slugify(name)).toLowerCase();
    if (!name || !slug) return;
    setBusy(true);
    try {
      const res = await postAuthJson<{ id?: string }>("/api/auth/organization/create", {
        name,
        slug,
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to create organization."));
        return;
      }
      setOrgName("");
      setOrgSlug("");
      setCreateOpen(false);
      if (res.data.id) {
        await postAuthJson("/api/auth/organization/set-active", { organizationId: res.data.id });
      }
      onToast("success", `Created workspace "${name}".`);
      await loadOrgs();
      await onSessionChange();
    } finally {
      setBusy(false);
    }
  };

  const handleSwitchOrg = async (organizationId: string | null) => {
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/organization/set-active", { organizationId });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to switch workspace."));
        return;
      }
      onToast(
        "info",
        organizationId ? "Active workspace switched." : "Switched to personal context.",
      );
      await onSessionChange();
    } finally {
      setBusy(false);
    }
  };

  const handleInviteMember = async (e: FormEvent) => {
    e.preventDefault();
    if (!activeOrganizationId || !inviteEmail.trim()) return;
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/organization/invite-member", {
        organizationId: activeOrganizationId,
        email: inviteEmail.trim(),
        role: inviteRole,
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to send organization invite."));
        return;
      }
      setInviteEmail("");
      onToast("success", "Organization invitation sent.");
      await loadActiveDetails();
    } finally {
      setBusy(false);
    }
  };

  const handleRemoveMember = async (memberIdOrEmail: string) => {
    if (!activeOrganizationId) return;
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/organization/remove-member", {
        organizationId: activeOrganizationId,
        memberIdOrEmail,
      });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to remove member."));
        return;
      }
      onToast("info", "Member removed.");
      await loadActiveDetails();
    } finally {
      setBusy(false);
    }
  };

  const handleCancelInvite = async (invitationId: string) => {
    setBusy(true);
    try {
      const res = await postAuthJson("/api/auth/organization/cancel-invitation", { invitationId });
      if (!res.ok) {
        onToast("error", extractApiError(res.data, "Unable to cancel invitation."));
        return;
      }
      onToast("info", "Invitation cancelled.");
      await loadActiveDetails();
    } finally {
      setBusy(false);
    }
  };

  const activeOrg = orgs.find((o) => o.id === activeOrganizationId) ?? null;

  return (
    <section className="ea-card overflow-hidden">
      <div className="flex items-start justify-between gap-3 px-5 pt-5 sm:px-6">
        <div>
          <h2 className="text-sm font-semibold">Organizations</h2>
          <p className="ea-hint mt-0.5">Switch active workspace or manage team members.</p>
        </div>
        <button
          type="button"
          onClick={() => setCreateOpen((prev) => !prev)}
          className="ea-btn-secondary min-h-8 px-3 text-[13px]"
        >
          <Plus className="h-3.5 w-3.5" />
          New workspace
        </button>
      </div>

      {pendingInviteId && (
        <div className="px-5 pt-4 sm:px-6">
          <div className="ea-alert ea-alert-info items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs">
              <Mail className="h-4 w-4 shrink-0" />
              <span>You have a pending organization invitation.</span>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAcceptInvite()}
              className="ea-btn-primary min-h-8 px-3 text-xs"
            >
              Accept invite
            </button>
          </div>
        </div>
      )}

      {createOpen && (
        <form
          onSubmit={(e) => void handleCreateOrg(e)}
          className="ea-rise space-y-3 px-5 pt-4 pb-4 sm:px-6"
        >
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="new-org-name" className="ea-label text-xs">
                Workspace name
              </label>
              <input
                id="new-org-name"
                type="text"
                required
                placeholder="Acme Corp"
                value={orgName}
                onChange={(e) => {
                  setOrgName(e.target.value);
                  if (!orgSlug) setOrgSlug(slugify(e.target.value));
                }}
                className="ea-input min-h-10 text-sm"
              />
            </div>
            <div>
              <label htmlFor="new-org-slug" className="ea-label text-xs">
                Slug
              </label>
              <input
                id="new-org-slug"
                type="text"
                required
                spellCheck={false}
                placeholder="acme-corp"
                value={orgSlug}
                onChange={(e) => setOrgSlug(slugify(e.target.value))}
                className="ea-input min-h-10 font-mono text-sm"
              />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setCreateOpen(false)}
              className="ea-btn-ghost min-h-9 px-3 text-[13px]"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="ea-btn-primary min-h-9 px-3.5 text-[13px]"
            >
              {busy ? "Creating..." : "Create workspace"}
            </button>
          </div>
        </form>
      )}

      <div className="mt-4 border-t" style={{ borderColor: "var(--border-subtle)" }}>
        {loading ? (
          <div className="px-5 py-4 sm:px-6">
            <div className="ea-skeleton h-10 w-full" />
          </div>
        ) : orgs.length === 0 ? (
          <div
            className="flex items-center gap-3 px-5 py-4 text-sm sm:px-6"
            style={{ color: "var(--text-secondary)" }}
          >
            <Building2 className="h-4 w-4 shrink-0" style={{ color: "var(--text-tertiary)" }} />
            No workspaces yet. Create one above to invite teammates.
          </div>
        ) : (
          <ul>
            {orgs.map((org) => {
              const isActive = org.id === activeOrganizationId;
              return (
                <li
                  key={org.id}
                  className="flex items-center justify-between gap-3 border-b px-5 py-3 last:border-b-0 sm:px-6"
                  style={{ borderColor: "var(--border-subtle)" }}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <Building2
                      className="h-4 w-4 shrink-0"
                      style={{
                        color: isActive ? "var(--brand-accent-text)" : "var(--text-tertiary)",
                      }}
                    />
                    <div className="min-w-0">
                      <div className="truncate text-sm font-medium">{org.name}</div>
                      <div className="ea-hint font-mono">/{org.slug}</div>
                    </div>
                  </div>
                  {isActive ? (
                    <span className="ea-badge ea-badge-success">
                      <Check className="h-3 w-3" />
                      Active
                    </span>
                  ) : (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleSwitchOrg(org.id)}
                      className="ea-btn-secondary min-h-8 px-3 text-xs"
                    >
                      Switch
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>

      {activeOrg && (
        <div
          className="space-y-4 border-t px-5 py-4 sm:px-6"
          style={{ borderColor: "var(--border-subtle)", background: "var(--bg-muted)" }}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold">
              <Users className="h-3.5 w-3.5" />
              {activeOrg.name} members ({members.length})
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSwitchOrg(null)}
              className="ea-link text-xs"
            >
              Clear active
            </button>
          </div>

          <ul className="space-y-1.5">
            {members.map((m) => (
              <li
                key={m.id}
                className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs"
                style={{ borderColor: "var(--border-subtle)", background: "var(--bg-surface)" }}
              >
                <div className="min-w-0">
                  <span className="font-medium">{m.user?.name || m.user?.email || m.userId}</span>
                  {m.user?.email && m.user?.name && (
                    <span className="ml-1.5" style={{ color: "var(--text-secondary)" }}>
                      {m.user.email}
                    </span>
                  )}
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="ea-badge">{m.role}</span>
                  {m.userId !== currentUserId && (
                    <button
                      type="button"
                      disabled={busy}
                      aria-label={`Remove ${m.user?.email || m.userId}`}
                      onClick={() => void handleRemoveMember(m.id)}
                      className="ea-icon-btn h-7 w-7 hover:!text-red-500"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>

          {invitations.length > 0 && (
            <div className="space-y-1.5">
              <div className="ea-hint font-medium">Pending invitations</div>
              {invitations.map((inv) => (
                <div
                  key={inv.id}
                  className="flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs"
                  style={{ borderColor: "var(--border-subtle)", background: "var(--bg-surface)" }}
                >
                  <span className="truncate">
                    {inv.email} <span className="ea-hint">({inv.role})</span>
                  </span>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleCancelInvite(inv.id)}
                    className="ea-link text-xs"
                  >
                    Cancel
                  </button>
                </div>
              ))}
            </div>
          )}

          <form
            onSubmit={(e) => void handleInviteMember(e)}
            className="flex flex-col gap-2 sm:flex-row"
          >
            <label htmlFor="org-invite-email" className="sr-only">
              Teammate email
            </label>
            <input
              id="org-invite-email"
              type="email"
              required
              spellCheck={false}
              placeholder="teammate@company.com"
              value={inviteEmail}
              onChange={(e) => setInviteEmail(e.target.value)}
              className="ea-input min-h-9 flex-1 text-xs"
            />
            <select
              aria-label="Member role"
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value === "admin" ? "admin" : "member")}
              className="ea-input min-h-9 text-xs sm:w-28"
            >
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </select>
            <button
              type="submit"
              disabled={busy}
              className="ea-btn-primary min-h-9 shrink-0 px-3 text-xs"
            >
              <UserPlus className="h-3.5 w-3.5" />
              Invite
            </button>
          </form>
        </div>
      )}
    </section>
  );
}
