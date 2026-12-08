import { useCallback, useEffect, useState } from "react";
import "./IncidentManagement.css";
import { authenticatedFetch } from "./api";

type Incident = {
  id: string;
  organization_id: string;
  title: string;
  description?: string;
  severity: string;
  status: string;
  created_at: string;
  updated_at?: string;
  assignments?: {
    id: string;
    full_name: string;
    email: string;
    assigned_at: string;
  }[];
  notes?: {
    id: string;
    user_id?: string;
    note: string;
    created_at: string;
  }[];
};

type Summary = {
  total: number;
  breakdown: {
    status: string;
    severity: string;
    count: number;
  }[];
};

const statuses = [
  "NEW",
  "INVESTIGATING",
  "CONTAINED",
  "RESOLVED",
  "CLOSED",
];

const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

export default function IncidentManagement() {
  const [organizationId, setOrganizationId] = useState("");
  const [organizationRole, setOrganizationRole] = useState("");
  const [organizationLoading, setOrganizationLoading] = useState(true);
  const [provisioningDemoData, setProvisioningDemoData] = useState(false);

  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [selected, setSelected] = useState<Incident | null>(null);

  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [search, setSearch] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const [showCreate, setShowCreate] = useState(false);
  const [creatingIncident, setCreatingIncident] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState("MEDIUM");

  const [note, setNote] = useState("");
  const [noteUserId, setNoteUserId] = useState("");
  const [assignUserId, setAssignUserId] = useState("");

  const request = async (
    path: string,
    options: RequestInit = {}
  ) => {
    const headers = new Headers(options.headers);
    if (options.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const response = await authenticatedFetch(path, { ...options, headers });
    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(
        typeof data.detail === "string"
          ? data.detail
          : `Request failed (${response.status})`
      );
    }

    return data;
  };

  // Always resolve tenant scope from the authenticated PostgreSQL user record.
  // Do not trust a manually typed or stale organization UUID from localStorage.
  useEffect(() => {
    let active = true;

    async function loadOrganization() {
      setOrganizationLoading(true);
      setError("");

      try {
        const response = await authenticatedFetch("/auth/me");
        const payload = await response.json().catch(() => ({}));
        const user = payload.user ?? payload;

        if (!response.ok || !user.id || !user.email) {
          throw new Error(
            typeof payload.detail === "string"
              ? payload.detail
              : "Your login session is invalid. Please sign in again."
          );
        }

        if (!user.organization_id) {
          localStorage.removeItem("nexagraph-organization-id");
          throw new Error(
            "Your account is not linked to an organization. Ask your organization administrator to assign one."
          );
        }

        if (active) {
          const actualOrganizationId = String(user.organization_id);
          localStorage.setItem(
            "nexagraph-organization-id",
            actualOrganizationId
          );
          setOrganizationId(actualOrganizationId);
          setOrganizationRole(String(user.role || "").toUpperCase());
        }
      } catch (err) {
        if (active) {
          setOrganizationId("");
          setError(
            err instanceof Error
              ? err.message
              : "Unable to identify your organization."
          );
        }
      } finally {
        if (active) setOrganizationLoading(false);
      }
    }

    void loadOrganization();
    return () => {
      active = false;
    };
  }, []);

  const loadData = useCallback(async () => {
    if (!organizationId.trim()) return;

    setLoading(true);
    setError("");

    try {
      const params = new URLSearchParams({
        organization_id: organizationId.trim(),
      });

      if (statusFilter) params.set("status", statusFilter);
      if (severityFilter) params.set("severity", severityFilter);
      if (search.trim()) params.set("search", search.trim());

      const [list, totals] = await Promise.all([
        request(`/incidents?${params.toString()}`),
        request(
          `/incidents/summary?organization_id=${encodeURIComponent(
            organizationId.trim()
          )}`
        ),
      ]);

      setIncidents(list);
      setSummary(totals);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Unable to load incidents."
      );
    } finally {
      setLoading(false);
    }
  }, [organizationId, statusFilter, severityFilter, search]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      loadData();
    }, 300);

    return () => window.clearTimeout(timer);
  }, [loadData]);

  async function provisionDemoData() {
    if (organizationRole !== "ORG_ADMIN" || provisioningDemoData) return;

    const confirmed = window.confirm(
      "Load the sample NexaGraph workspace data for this organization? This adds clearly labelled demonstration incidents, events, assets and related records. Existing records will not be overwritten or deleted."
    );
    if (!confirmed) return;

    setProvisioningDemoData(true);
    setError("");
    setMessage("");

    try {
      const result = await request("/incidents/provision-demo-data", {
        method: "POST",
      });
      setMessage(
        `Demo workspace data is ready. ${result.incidents_inserted ?? 0} new sample incidents were added.`
      );
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not load sample organization data."
      );
    } finally {
      setProvisioningDemoData(false);
    }
  }

  async function openIncident(id: string) {
    try {
      const data = await request(
        `/incidents/${id}?organization_id=${encodeURIComponent(
          organizationId.trim()
        )}`
      );
      setSelected(data);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not load incident."
      );
    }
  }

  async function createIncident(e: React.FormEvent) {
    e.preventDefault();

    const normalizedTitle = title.trim();
    if (creatingIncident) return;

    if (!organizationId.trim()) {
      setError("Your account is not linked to an organization. Sign in again or contact your organization administrator.");
      return;
    }

    if (!["SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST"].includes(organizationRole)) {
      setError("Your account does not have permission to create incidents. Ask an organization administrator for the Security Analyst or Organization Admin role.");
      return;
    }

    if (normalizedTitle.length < 3) {
      setError("Incident title must contain at least 3 characters.");
      return;
    }

    setCreatingIncident(true);
    setError("");
    setMessage("");

    try {
      const created = await request("/incidents", {
        method: "POST",
        body: JSON.stringify({
          organization_id: organizationId.trim(),
          title: normalizedTitle,
          description: description.trim() || null,
          severity,
        }),
      });

      setMessage(
        `Incident created successfully. Reference: ${created.id || "saved"}`
      );
      setTitle("");
      setDescription("");
      setSeverity("MEDIUM");
      setShowCreate(false);
      setSelected(created);
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Incident creation failed. Check your login role and Render API logs."
      );
    } finally {
      setCreatingIncident(false);
    }
  }

  async function updateIncident(
    field: "status" | "severity",
    value: string
  ) {
    if (!selected) return;

    try {
      await request(
        `/incidents/${selected.id}?organization_id=${encodeURIComponent(
          organizationId.trim()
        )}`,
        {
          method: "PATCH",
          body: JSON.stringify({ [field]: value }),
        }
      );

      setMessage("Incident updated successfully.");
      await openIncident(selected.id);
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Incident update failed."
      );
    }
  }

  async function assignIncident() {
    if (!selected || !assignUserId.trim()) return;

    try {
      await request(
        `/incidents/${selected.id}/assign?organization_id=${encodeURIComponent(
          organizationId.trim()
        )}`,
        {
          method: "POST",
          body: JSON.stringify({
            user_id: assignUserId.trim(),
          }),
        }
      );

      setAssignUserId("");
      setMessage("User assigned successfully.");
      await openIncident(selected.id);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Assignment failed."
      );
    }
  }

  async function removeAssignment(userId: string) {
    if (!selected) return;

    try {
      await request(
        `/incidents/${selected.id}/assign/${userId}?organization_id=${encodeURIComponent(
          organizationId.trim()
        )}`,
        { method: "DELETE" }
      );

      setMessage("Assignment removed.");
      await openIncident(selected.id);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not remove assignment."
      );
    }
  }

  async function addNote(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || !note.trim()) return;

    try {
      await request(
        `/incidents/${selected.id}/notes?organization_id=${encodeURIComponent(
          organizationId.trim()
        )}`,
        {
          method: "POST",
          body: JSON.stringify({
            note,
            user_id: noteUserId.trim() || null,
          }),
        }
      );

      setNote("");
      setMessage("Investigation note added.");
      await openIncident(selected.id);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not add note."
      );
    }
  }

  const countByStatus = (status: string) =>
    summary?.breakdown
      .filter((item) => item.status === status)
      .reduce((total, item) => total + item.count, 0) ?? 0;

  const countBySeverity = (value: string) =>
    summary?.breakdown
      .filter((item) => item.severity === value)
      .reduce((total, item) => total + item.count, 0) ?? 0;

  const investigationTimeline = selected ? [
    {
      id: "created",
      kind: "created",
      title: "Incident created",
      detail: selected.description || "Incident record created without a description.",
      at: selected.created_at,
    },
    ...(selected.updated_at && selected.updated_at !== selected.created_at ? [{
      id: "updated",
      kind: "updated",
      title: "Incident record updated",
      detail: `Current status: ${selected.status} · Severity: ${selected.severity}`,
      at: selected.updated_at,
    }] : []),
    ...(selected.notes || []).map((item) => ({
      id: item.id,
      kind: "note",
      title: "Investigation note",
      detail: item.note,
      at: item.created_at,
    })),
  ].filter((item) => item.at && !Number.isNaN(new Date(item.at).getTime()))
    .sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime()) : [];

  return (
    <section className="incident-module">
      <div className="incident-heading">
        <div>
          <span className="incident-eyebrow">SECURITY OPERATIONS</span>
          <h2>Incident Management</h2>
          <p>Monitor, investigate and manage security incidents.</p>
        </div>

        <button
          className="incident-primary"
          onClick={() => setShowCreate(!showCreate)}
          disabled={organizationLoading || !organizationId.trim() || !["SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST"].includes(organizationRole)}
          title={!["SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST"].includes(organizationRole) ? "Requires Organization Admin or Security Analyst role" : undefined}
        >
          + Create Incident
        </button>
      </div>

      <div className="incident-org">
        <label htmlFor="incident-org-id">Organization ID (automatically detected)</label>
        <input
          id="incident-org-id"
          value={organizationLoading ? "Loading your organization..." : organizationId}
          readOnly
          aria-describedby="incident-org-help"
          placeholder="No organization assigned to this account"
        />
        <small id="incident-org-help">
          This is taken from the organization linked to your signed-in account. It cannot be changed here.
        </small>
      </div>

      {error && (
        <div className="incident-alert incident-error" role="alert">
          {error}
          <button onClick={() => setError("")}>Dismiss</button>
        </div>
      )}

      {message && (
        <div className="incident-alert incident-success" role="status">
          {message}
          <button onClick={() => setMessage("")}>Dismiss</button>
        </div>
      )}

      {organizationId.trim() && (
        <>
          <div className="incident-metrics">
            <div className="incident-metric">
              <span>Total Incidents</span>
              <strong>{summary?.total ?? 0}</strong>
            </div>

            <div className="incident-metric critical">
              <span>Critical</span>
              <strong>{countBySeverity("CRITICAL")}</strong>
            </div>

            <div className="incident-metric high">
              <span>High</span>
              <strong>{countBySeverity("HIGH")}</strong>
            </div>

            <div className="incident-metric open">
              <span>Open</span>
              <strong>
                {countByStatus("NEW") +
                  countByStatus("INVESTIGATING") +
                  countByStatus("CONTAINED")}
              </strong>
            </div>

            <div className="incident-metric resolved">
              <span>Resolved</span>
              <strong>
                {countByStatus("RESOLVED") +
                  countByStatus("CLOSED")}
              </strong>
            </div>
          </div>

          {showCreate && (
            <form
              className="incident-create-form"
              onSubmit={createIncident}
            >
              <h3>Create Security Incident</h3>

              <label>
                Incident Title
                <input
                  required
                  minLength={3}
                  maxLength={250}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Enter incident title"
                />
              </label>

              <label>
                Description
                <textarea
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  placeholder="Describe the security incident"
                />
              </label>

              <label>
                Severity
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                >
                  {severities.map((value) => (
                    <option key={value}>{value}</option>
                  ))}
                </select>
              </label>

              <div className="incident-actions">
                <button
                  type="submit"
                  className="incident-primary"
                  disabled={creatingIncident || organizationLoading}
                >
                  {creatingIncident ? "Creating incident..." : "Create Incident"}
                </button>
                <button
                  type="button"
                  onClick={() => setShowCreate(false)}
                >
                  Cancel
                </button>
              </div>
            </form>
          )}

          <div className="incident-content">
            <div className="incident-list-panel">
              <div className="incident-list-heading">
                <h3>Security Incidents</h3>
                <button onClick={loadData}>↻ Refresh</button>
              </div>

              <div className="incident-filters">
                <input
                  placeholder="Search incidents..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />

                <select
                  value={statusFilter}
                  onChange={(e) => setStatusFilter(e.target.value)}
                >
                  <option value="">All Statuses</option>
                  {statuses.map((value) => (
                    <option key={value}>{value}</option>
                  ))}
                </select>

                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                >
                  <option value="">All Severities</option>
                  {severities.map((value) => (
                    <option key={value}>{value}</option>
                  ))}
                </select>
              </div>

              {loading ? (
                <p className="incident-empty">Loading incidents...</p>
              ) : incidents.length === 0 ? (
                <div className="incident-empty">
                  <h3>No incidents recorded yet</h3>
                  <p>
                    This organization currently has no incidents matching these filters.
                    Create a real incident here or generate one from a Security Intelligence finding.
                  </p>
                  <div className="incident-actions">
                    <button
                      type="button"
                      className="incident-primary"
                      onClick={() => setShowCreate(true)}
                      disabled={!["SUPER_ADMIN", "ORG_ADMIN", "SECURITY_ANALYST"].includes(organizationRole)}
                    >
                      Create your first incident
                    </button>
                    {organizationRole === "ORG_ADMIN" &&
                      !statusFilter &&
                      !severityFilter &&
                      !search.trim() && (
                      <button
                        type="button"
                        onClick={provisionDemoData}
                        disabled={provisioningDemoData}
                      >
                        {provisioningDemoData
                          ? "Loading sample data..."
                          : "Load sample demo incidents"}
                      </button>
                    )}
                  </div>
                  {organizationRole === "ORG_ADMIN" && (
                    <small>
                      Sample records are synthetic and are only added when you explicitly request them.
                    </small>
                  )}
                </div>
              ) : (
                <div className="incident-table-wrap">
                  <table className="incident-table">
                    <thead>
                      <tr>
                        <th>Incident</th>
                        <th>Severity</th>
                        <th>Status</th>
                        <th>Created</th>
                      </tr>
                    </thead>

                    <tbody>
                      {incidents.map((item) => (
                        <tr
                          key={item.id}
                          className={
                            selected?.id === item.id ? "selected" : ""
                          }
                          onClick={() => openIncident(item.id)}
                        >
                          <td>
                            <strong>{item.title}</strong>
                            <small>{item.id}</small>
                          </td>
                          <td>
                            <span
                              className={`incident-badge ${item.severity.toLowerCase()}`}
                            >
                              {item.severity}
                            </span>
                          </td>
                          <td>{item.status}</td>
                          <td>
                            {new Date(item.created_at).toLocaleDateString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="incident-detail-panel">
              {!selected ? (
                <div className="incident-empty">
                  <h3>Incident Investigation</h3>
                  <p>Select an incident to view its details.</p>
                </div>
              ) : (
                <>
                  <span className="incident-eyebrow">
                    INCIDENT DETAILS
                  </span>

                  <h3>{selected.title}</h3>
                  <small className="incident-id">{selected.id}</small>

                  <p>
                    {selected.description || "No description provided."}
                  </p>

                  <div className="incident-edit-fields">
                    <label>
                      Severity
                      <select
                        value={selected.severity}
                        onChange={(e) =>
                          updateIncident("severity", e.target.value)
                        }
                      >
                        {severities.map((value) => (
                          <option key={value}>{value}</option>
                        ))}
                      </select>
                    </label>

                    <label>
                      Status
                      <select
                        value={selected.status}
                        onChange={(e) =>
                          updateIncident("status", e.target.value)
                        }
                      >
                        {statuses.map((value) => (
                          <option key={value}>{value}</option>
                        ))}
                      </select>
                    </label>
                  </div>

                  <h4>Assigned Responders</h4>

                  <div className="incident-assignment">
                    <input
                      placeholder="Enter active user UUID"
                      value={assignUserId}
                      onChange={(e) => setAssignUserId(e.target.value)}
                    />
                    <button onClick={assignIncident}>Assign</button>
                  </div>

                  {selected.assignments?.map((person) => (
                    <div
                      className="incident-person"
                      key={person.id}
                    >
                      <div>
                        <strong>{person.full_name}</strong>
                        <small>{person.email}</small>
                      </div>
                      <button
                        onClick={() => removeAssignment(person.id)}
                      >
                        Remove
                      </button>
                    </div>
                  ))}

                  <h4>Investigation Notes</h4>

                  <form className="incident-note-form" onSubmit={addNote}>
                    <textarea
                      required
                      value={note}
                      onChange={(e) => setNote(e.target.value)}
                      placeholder="Record investigation findings..."
                    />

                    <input
                      placeholder="Responder UUID (optional)"
                      value={noteUserId}
                      onChange={(e) => setNoteUserId(e.target.value)}
                    />

                    <button type="submit" className="incident-primary">
                      Add Investigation Note
                    </button>
                  </form>

                  <h4>Investigation timeline</h4>
                  <p className="incident-timeline-hint">
                    Chronological record assembled from the incident creation,
                    latest record update and saved investigation notes.
                  </p>
                  <div className="incident-timeline">
                    {investigationTimeline.length ? investigationTimeline.map((entry) => (
                      <article className={`incident-timeline-entry ${entry.kind}`} key={entry.id}>
                        <span className="incident-timeline-marker" aria-hidden="true" />
                        <div>
                          <strong>{entry.title}</strong>
                          <p>{entry.detail}</p>
                          <small>{new Date(entry.at).toLocaleString()}</small>
                        </div>
                      </article>
                    )) : (
                      <p className="incident-empty">No timeline activity is available.</p>
                    )}
                  </div>
                </>
              )}
            </div>
          </div>
        </>
      )}

      {!organizationId.trim() && (
        <div className="incident-empty">
          Enter your organization UUID and select Connect to load incidents.
        </div>
      )}
    </section>
  );
}