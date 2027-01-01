import { usePermissions } from "../usePermissions.js";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  Search,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  AlertCircle,
  X,
} from "lucide-react";

import { api, isAbortError } from "../api";
import {
  presentError,
  presentMutationFailure,
  presentRefreshFailure,
  formatErrorMessage,
} from "../errorPresentation.js";
import "./AlertManagement.css";

const PAGE_SIZE = 10;

export default function AlertManagement({ onAlertUpdated }) {
  const permissions = usePermissions();
  const [storedAlerts, setAlerts] = useState([]);
  const [stats, setStats] = useState(null);
  const [resourceFailures, setResourceFailures] = useState({});
  const [loadedQuery, setLoadedQuery] = useState(null);

  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [sourceIp, setSourceIp] = useState("");
  const [appliedSourceIp, setAppliedSourceIp] = useState("");

  const [page, setPage] = useState(0);
  const [storedHasNextPage, setHasNextPage] = useState(false);

  const currentQuery = JSON.stringify([
    severity,
    status,
    appliedSourceIp,
    page,
  ]);

  const hasLoadedAlerts = loadedQuery === currentQuery;

  const alerts = hasLoadedAlerts
    ? storedAlerts
    : [];

  const hasNextPage =
    hasLoadedAlerts && storedHasNextPage;

  const [selectedAlert, setSelectedAlert] = useState(null);
  const [loading, setLoading] = useState(true);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [updating, setUpdating] = useState(false);

  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [mutationWarning, setMutationWarning] = useState(null);

  // Request lifecycle references.
  const mountedRef = useRef(false);
  const listControllerRef = useRef(null);
  const detailControllerRef = useRef(null);
  const mutationLockRef = useRef(false);

  // Track component lifetime.
  useEffect(() => {
    mountedRef.current = true;

    return () => {
      mountedRef.current = false;

      const listController = listControllerRef.current;
      const detailController = detailControllerRef.current;

      listControllerRef.current = null;
      detailControllerRef.current = null;

      listController?.abort();
      detailController?.abort();
    };
  }, []);

  // Retrieve filtered alerts and global statistics.
  const loadAlerts = useCallback(async () => {
    if (!mountedRef.current) {
      return { cancelled: true, failed: [] };
    }

    const previousController =
      listControllerRef.current;

    const controller = new AbortController();

    listControllerRef.current = controller;

    previousController?.abort();

    const { signal } = controller;

    setLoading(true);
    setError("");

    const isCurrent = () =>
      mountedRef.current &&
      !signal.aborted &&
      listControllerRef.current === controller;

    try {
      const [alertResult, statsResult] =
        await Promise.allSettled([
          api.listAlerts({
            severity,
            status,
            sourceIp: appliedSourceIp,
            limit: PAGE_SIZE + 1,
            offset: page * PAGE_SIZE,
            signal,
          }),
          api.alertStats({ signal }),
        ]);

      if (!isCurrent()) {
        return { cancelled: true, failed: [] };
      }

      const failed = [];
      const successful = [];
      const cancelled = [];
      const failures = {};

      if (alertResult.status === "fulfilled") {
        const records =
          alertResult.value.alerts ?? [];

        setHasNextPage(
          records.length > PAGE_SIZE
        );

        setAlerts(
          records.slice(0, PAGE_SIZE)
        );

        setLoadedQuery(currentQuery);
        successful.push("alerts");
      } else {
        const presentation = presentError(
          alertResult.reason,
          { signal }
        );

        if (presentation.silent) {
          cancelled.push("alerts");
        } else {
          failures.alerts = presentation;

          failed.push(
            `Security alerts: ${formatErrorMessage(presentation)}`
          );
        }
      }

      if (statsResult.status === "fulfilled") {
        setStats(statsResult.value);
        successful.push("stats");
      } else {
        const presentation = presentError(
          statsResult.reason,
          { signal }
        );

        if (presentation.silent) {
          cancelled.push("stats");
        } else {
          failures.stats = presentation;

          failed.push(
            `Alert statistics: ${formatErrorMessage(presentation)}`
          );
        }
      }

      setResourceFailures((previous) => {
        const next = { ...previous };

        for (const resource of successful) {
          delete next[resource];
        }

        return {
          ...next,
          ...failures,
        };
      });

      return {
        cancelled: cancelled.length > 0,
        failed,
        successful,
        failures,
      };
    } catch (err) {
      if (!isCurrent() || isAbortError(err)) {
        return { cancelled: true, failed: [] };
      }

      const presentation = presentError(err, { signal });

      if (presentation.silent) {
        return { cancelled: true, failed: [] };
      }

      setResourceFailures((previous) => ({
        ...previous,
        alerts: presentation,
        stats: presentation,
      }));

      return {
        cancelled: false,
        failed: [formatErrorMessage(presentation)],
        failures: {
          alerts: presentation,
          stats: presentation,
        },
      };
    } finally {
      if (
        mountedRef.current &&
        listControllerRef.current === controller
      ) {
        listControllerRef.current = null;
        setLoading(false);
      }
    }
  }, [severity, status, appliedSourceIp, page, currentQuery]);

  // Load data when filters or pagination change.
  useEffect(() => {
    let disposed = false;

    Promise.resolve().then(() => {
      if (!disposed && mountedRef.current) {
        loadAlerts();
      }
    });

    return () => {
      disposed = true;

      const controller =
        listControllerRef.current;

      listControllerRef.current = null;

      controller?.abort();
    };
  }, [loadAlerts]);

  // Retrieve full details for an individual alert.
  const handleViewAlert = async (alertId) => {
    if (
      !mountedRef.current ||
      mutationLockRef.current
    ) {
      return;
    }

    const previousController =
      detailControllerRef.current;

    const controller = new AbortController();

    detailControllerRef.current = controller;

    previousController?.abort();

    const { signal } = controller;

    setDetailsLoading(true);
    setSelectedAlert(null);
    setError("");
    setSuccess("");

    try {
      const result = await api.alertById(
        alertId,
        { signal }
      );

      if (
        !mountedRef.current ||
        signal.aborted ||
        detailControllerRef.current !== controller
      ) {
        return;
      }

      setSelectedAlert(result);
    } catch (err) {
      if (
        !mountedRef.current ||
        signal.aborted ||
        isAbortError(err) ||
        detailControllerRef.current !== controller
      ) {
        return;
      }

      const presentation = presentError(err, { signal });

      if (presentation.silent) {
        return;
      }

      setError(
        `Alert details: ${formatErrorMessage(presentation)}`
      );
    } finally {
      if (
        mountedRef.current &&
        detailControllerRef.current === controller
      ) {
        detailControllerRef.current = null;
        setDetailsLoading(false);
      }
    }
  };

  // Acknowledge or resolve an alert.
  const handleAlertAction = async (action) => {
    if (
      !mountedRef.current ||
      !selectedAlert ||
      loading ||
      updating ||
      detailsLoading ||
      mutationLockRef.current
    ) {
      return;
    }

    if (
      action !== "acknowledge" &&
      action !== "resolve"
    ) {
      setError("Unsupported alert action.");
      return;
    }

    const alertId = selectedAlert.id;

    mutationLockRef.current = true;
    setMutationWarning(null);

    setUpdating(true);
    setError("");
    setSuccess("");

    try {
      let mutationResult;

      // Phase 1: Perform the mutation.
      try {
        if (action === "acknowledge") {
          mutationResult =
            await api.acknowledgeAlert(alertId);
        } else if (action === "resolve") {
          mutationResult =
            await api.resolveAlert(alertId);
        } else {
          throw new Error(
            "Unsupported alert action."
          );
        }
      } catch (err) {
        if (!mountedRef.current) {
          return;
        }

        const presentation = presentMutationFailure(
          err,
          { requestStarted: true }
        );

        if (presentation.silent) {
          return;
        }

        if (presentation.outcomeUnknown) {
          setSelectedAlert(null);
          setMutationWarning({
            ...presentation,
            alertId,
          });
        } else if (
          presentation.severity === "warning"
        ) {
          setMutationWarning(presentation);
        } else {
          setError(
            formatErrorMessage(presentation)
          );
        }

        return;
      }

      // Phase 2: Preserve confirmed mutation success.
      if (mountedRef.current) {
        setSuccess(
          `Alert #${alertId} status updated successfully.`
        );

        if (mutationResult?.status) {
          setSelectedAlert((previous) =>
            previous?.id === alertId
              ? {
                  ...previous,
                  status: mutationResult.status,
                }
              : previous
          );
        }
      }

      // Phase 3: Refresh independent resources.
      const refreshDetails = async () => {
        if (!mountedRef.current) {
          return { cancelled: true };
        }

        const previousController =
          detailControllerRef.current;

        const controller =
          new AbortController();

        detailControllerRef.current = controller;

        previousController?.abort();

        const isCurrent = () =>
          mountedRef.current &&
          !controller.signal.aborted &&
          detailControllerRef.current === controller;

        try {
          const updatedAlert =
            await api.alertById(alertId, {
              signal: controller.signal,
            });

          if (isCurrent()) {
            setSelectedAlert(updatedAlert);
            return { cancelled: false };
          }

          return { cancelled: true };
        } catch (err) {
          if (isCurrent() && !isAbortError(err)) {
            throw err;
          }

          return { cancelled: true };
        } finally {
          if (
            detailControllerRef.current ===
            controller
          ) {
            detailControllerRef.current = null;
          }
        }
      };

      const detailsPromise = refreshDetails();

      const listPromise = mountedRef.current
        ? loadAlerts()
        : Promise.resolve({
            cancelled: true,
            failed: [],
          });

      const dashboardPromise =
        (async () => {
          return onAlertUpdated?.();
        })();

      const [
        detailsResult,
        listResult,
        dashboardResult,
      ] = await Promise.allSettled([
        detailsPromise,
        listPromise,
        dashboardPromise,
      ]);

      // Phase 4: Report refresh failures separately.
      if (!mountedRef.current) {
        return;
      }

      const successful = [];
      const failed = [];
      const cancelled = [];

      if (detailsResult.status === "rejected") {
        failed.push("Alert details");
      } else if (detailsResult.value?.cancelled) {
        cancelled.push("Alert details");
      } else {
        successful.push("Alert details");
      }

      if (listResult.status === "rejected") {
        failed.push("Alert list and statistics");
      } else {
        const result = listResult.value;

        if (result?.failed?.length > 0) {
          failed.push("Alert list or statistics");
        }

        if (result?.cancelled) {
          cancelled.push("Alert list or statistics");
        }

        if (
          !result?.cancelled &&
          result?.failed?.length === 0
        ) {
          successful.push("Alert list and statistics");
        }
      }

      if (dashboardResult.status === "rejected") {
        failed.push("Overview dashboard");
      } else {
        successful.push("Overview dashboard");
      }

      const presentation = presentRefreshFailure({
        successful,
        failed,
        cancelled,
        operationSucceeded: true,
      });

      if (!presentation.silent) {
        setMutationWarning({
          ...presentation,
          affectedResources: [
            ...new Set([...failed, ...cancelled]),
          ],
        });
      }
    } finally {
      mutationLockRef.current = false;

      if (mountedRef.current) {
        setUpdating(false);
      }
    }
  };

  // Apply exact source IP search.
  const handleSearch = (event) => {
    event.preventDefault();

    setPage(0);
    setAppliedSourceIp(sourceIp.trim());
    setSelectedAlert(null);
    setSuccess("");
  };

  // Reset all active filters.
  const handleResetFilters = () => {
    setSeverity("");
    setStatus("");
    setSourceIp("");
    setAppliedSourceIp("");
    setPage(0);
    setSelectedAlert(null);
    setSuccess("");
  };

  const failedResources = Object.keys(resourceFailures);

  const availableResources = [
    ...(hasLoadedAlerts && !resourceFailures.alerts
      ? ["alerts"]
      : []),
    ...(stats != null && !resourceFailures.stats
      ? ["stats"]
      : []),
  ];

  const resourcePresentation = presentRefreshFailure({
    successful: availableResources,
    failed: failedResources,
  });

  const summaryCards = [
    {
      label: "Total Alerts",
      value: stats?.total ?? null,
      className: "total",
    },
    {
      label: "Open Alerts",
      value: stats?.open ?? null,
      className: "open",
    },
    {
      label: "Acknowledged",
      value: stats?.acknowledged ?? null,
      className: "acknowledged",
    },
    {
      label: "Resolved",
      value: stats?.resolved ?? null,
      className: "resolved",
    },
  ];

  return (
    <div className="alert-management">
      {/* Summary statistics */}
      <div className="am-summary-grid">
        {summaryCards.map((card) => (
          <div
            key={card.label}
            className={`panel am-summary-card ${card.className}`}
          >
            <span>{card.label}</span>
            <strong>{card.value ?? "—"}</strong>
            {resourceFailures.stats && (
              <span>
                {stats != null
                  ? "Previously loaded data"
                  : "Data unavailable"}
              </span>
            )}
          </div>
        ))}
      </div>

      {!resourcePresentation.silent && (
        <section
          className="panel"
          role={
            resourcePresentation.severity === "warning"
              ? "status"
              : "alert"
          }
          style={{
            padding: "16px",
            borderColor:
              resourcePresentation.severity === "warning"
                ? "#efb65e"
                : "#ef4444",
          }}
        >
          <strong>{resourcePresentation.title}</strong>

          <p>{formatErrorMessage(resourcePresentation)}</p>

          {resourceFailures.alerts && (
            <p>
              Security alerts:{" "}
              {formatErrorMessage(resourceFailures.alerts)}
              {" "}
              {hasLoadedAlerts
                ? "Showing previously loaded records for the current filters and page."
                : "Alert records are unavailable."}
            </p>
          )}

          {resourceFailures.stats && (
            <p>
              Alert statistics:{" "}
              {formatErrorMessage(resourceFailures.stats)}
              {" "}
              {stats != null
                ? "Showing previously loaded statistics."
                : "Statistics are unavailable."}
            </p>
          )}
        </section>
      )}

      {mutationWarning && (
        <section
          className="panel"
          role="status"
          style={{
            padding: "16px",
            borderColor: "#efb65e",
            background: "rgba(239, 182, 94, 0.08)",
          }}
        >
          <strong>{mutationWarning.title}</strong>

          <p>
            {formatErrorMessage(mutationWarning)}
          </p>

          {mutationWarning.affectedResources?.length > 0 && (
            <p>
              Affected resources:{" "}
              {mutationWarning.affectedResources.join(", ")}.
              {" "}Refresh these resources without repeating
              the completed alert operation.
            </p>
          )}

          {mutationWarning.outcomeUnknown && (
            <p>
              Refresh the alert list and reopen
              {" "}alert #{mutationWarning.alertId}
              {" "}to verify its current status.
              Do not repeat the operation until
              its outcome has been checked.
            </p>
          )}

          <button
            type="button"
            className="am-button"
            disabled={
              loading || updating || detailsLoading
            }
            onClick={() => setMutationWarning(null)}
          >
            Dismiss warning
          </button>
        </section>
      )}

      {/* Main alert management panel */}
      <section className="panel recent-panel">
        <div className="panel-heading">
          <div>
            <h3>Security Alert Management</h3>
            <p>
              Investigate, acknowledge and resolve detected security threats.
            </p>
          </div>

          <button
            type="button"
            className="am-button"
            disabled={loading || updating || detailsLoading}
            onClick={loadAlerts}
          >
            <RefreshCw size={16} />
            Refresh
          </button>
        </div>

        {/* Filters */}
        <div className="am-filter-bar">
          <form
            className="am-search-form"
            onSubmit={handleSearch}
          >
            <div className="am-search-input">
              <Search size={17} />

              <input
              id="alert-source-ip"
              name="source_ip"
                type="text"
                aria-label="Source IP address"
                placeholder="Enter exact source IP"
                value={sourceIp}
                disabled={updating || detailsLoading}
                onChange={(event) =>
                  setSourceIp(event.target.value)
                }
              />
            </div>

            <button
              type="submit"
              className="am-button"
              disabled={loading || updating || detailsLoading}
            >
              Search
            </button>
          </form>

          <select
          id="alert-severity"
          name="severity"
            aria-label="Filter by severity"
            value={severity}
            disabled={loading || updating || detailsLoading}
            onChange={(event) => {
              setSeverity(event.target.value);
              setPage(0);
              setSelectedAlert(null);
              setSuccess("");
            }}
          >
            <option value="">All Severities</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>

          <select
          id="alert-status"
          name="status"
            aria-label="Filter by status"
            value={status}
            disabled={loading || updating || detailsLoading}
            onChange={(event) => {
              setStatus(event.target.value);
              setPage(0);
              setSelectedAlert(null);
              setSuccess("");
            }}
          >
            <option value="">All Statuses</option>
            <option value="OPEN">Open</option>
            <option value="ACKNOWLEDGED">
              Acknowledged
            </option>
            <option value="RESOLVED">Resolved</option>
          </select>

          <button
            type="button"
            className="am-button"
            disabled={loading || updating || detailsLoading}
            onClick={handleResetFilters}
          >
            Reset Filters
          </button>
        </div>

        {/* Feedback messages */}
        {error && (
          <div className="am-message am-error" role="alert">
            <AlertCircle size={17} />
            {error}
          </div>
        )}

        {success && (
          <div className="am-message am-success" role="status">
            <ShieldCheck size={17} />
            {success}
          </div>
        )}

        {/* Alert table */}
        {loading ? (
          <div className="empty-table">
            <RefreshCw size={24} />
            <strong>Loading security alerts...</strong>
          </div>
        ) : !hasLoadedAlerts ? (
          <div className="empty-table">
            <AlertCircle size={25} />
            <strong>Alert records unavailable</strong>
            <span>
              Refresh to retrieve records for the current filters.
            </span>
          </div>
        ) : alerts.length === 0 ? (
          <div className="empty-table">
            {resourceFailures.alerts ? (
              <>
                <AlertCircle size={25} />
                <strong>Current alert records could not be verified</strong>
                <span>
                  The last successful request returned no matching alerts.
                </span>
              </>
            ) : (
              <>
                <ShieldCheck size={25} />
                <strong>No matching alerts found</strong>
              </>
            )}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="alerts-table am-alert-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>DETECTION RULE</th>
                  <th>SOURCE IP</th>
                  <th>SEVERITY</th>
                  <th>ATTEMPTS</th>
                  <th>STATUS</th>
                  <th>CREATED</th>
                  <th>ACTION</th>
                </tr>
              </thead>

              <tbody>
                {alerts.map((alert) => (
                  <tr key={alert.id}>
                    <td>#{alert.id}</td>

                    <td>
                      <strong>{alert.rule}</strong>
                    </td>

                    <td className="ip-cell">
                      {alert.source_ip}
                    </td>

                    <td>
                      <span
                        className={`severity-badge ${alert.severity?.toLowerCase()}`}
                      >
                        {alert.severity}
                      </span>
                    </td>

                    <td>{alert.attempts}</td>

                    <td>
                      <span
                        className={`status-badge ${alert.status?.toLowerCase()}`}
                      >
                        {alert.status}
                      </span>
                    </td>

                    <td>{alert.created_at}</td>

                    <td>
                      <button
                        type="button"
                        className="am-button am-view-button"
                        disabled={detailsLoading || updating}
                        onClick={() =>
                          handleViewAlert(alert.id)
                        }
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination */}
        <div className="am-pagination">
          <span>
            {loading
              ? "Loading alert records..."
              : !hasLoadedAlerts
                ? "Alert records unavailable"
                : alerts.length > 0
                  ? `${resourceFailures.alerts ? "Previously loaded: " : ""}Showing ${page * PAGE_SIZE + 1}–${page * PAGE_SIZE + alerts.length}`
                  : resourceFailures.alerts
                    ? "Previous result was empty; current records unverified"
                    : "No alerts on this page"}
          </span>

          <div className="am-pagination-controls">
            <button
              type="button"
              className="am-button"
              disabled={
                page === 0 ||
                loading ||
                updating ||
                detailsLoading
              }
              onClick={() => {
                setPage((previous) => previous - 1);
                setSelectedAlert(null);
              }}
            >
              <ChevronLeft size={17} />
              Previous
            </button>

            <span>Page {page + 1}</span>

            <button
              type="button"
              className="am-button"
              disabled={
                !hasNextPage ||
                loading ||
                updating ||
                detailsLoading
              }
              onClick={() => {
                setPage((previous) => previous + 1);
                setSelectedAlert(null);
              }}
            >
              Next
              <ChevronRight size={17} />
            </button>
          </div>
        </div>
      </section>

      {detailsLoading && (
        <section className="panel am-details-panel">
          <div className="empty-table">
            <RefreshCw size={24} />
            <strong>Loading alert details...</strong>
          </div>
        </section>
      )}

      {/* Individual alert details */}
      {selectedAlert && (
        <section className="panel am-details-panel">
          <div className="panel-heading">
            <div>
              <h3>Alert Details — #{selectedAlert.id}</h3>
              <p>Review detection evidence and alert status.</p>
            </div>

            <button
              type="button"
              className="am-button"
              disabled={updating}
              onClick={() => setSelectedAlert(null)}
              aria-label="Close alert details"
            >
              <X size={17} />
              Close
            </button>
          </div>

          <div className="am-details-grid">
            <div className="am-detail-item">
              <span>Source IP</span>
              <strong>{selectedAlert.source_ip}</strong>
            </div>

            <div className="am-detail-item">
              <span>Severity</span>
              <strong>
                <span
                  className={`severity-badge ${selectedAlert.severity?.toLowerCase()}`}
                >
                  {selectedAlert.severity}
                </span>
              </strong>
            </div>

            <div className="am-detail-item">
              <span>Failed Attempts</span>
              <strong>{selectedAlert.attempts}</strong>
            </div>

            <div className="am-detail-item">
              <span>Current Status</span>
              <strong>
                <span
                  className={`status-badge ${selectedAlert.status?.toLowerCase()}`}
                >
                  {selectedAlert.status}
                </span>
              </strong>
            </div>
          </div>

          <div className="am-description">
            <h4>Detection Rule</h4>
            <p>{selectedAlert.rule}</p>
          </div>

          <div className="am-description">
            <h4>Detection Evidence</h4>
            <p>{selectedAlert.message}</p>
          </div>

          <div className="am-description">
            <h4>Created At</h4>
            <p>{selectedAlert.created_at}</p>
          </div>

          <div
            className="am-actions"
            hidden={
              !permissions.canAcknowledgeAlerts &&
              !permissions.canResolveAlerts
            }
            style={
              !permissions.canAcknowledgeAlerts &&
              !permissions.canResolveAlerts
                ? { display: "none" }
                : undefined
            }
          >
            <button
              type="button"
              className="am-button am-acknowledge-button"
              hidden={!permissions.canAcknowledgeAlerts}
              style={
                !permissions.canAcknowledgeAlerts
                  ? { display: "none" }
                  : undefined
              }
              disabled={
                loading ||
                detailsLoading ||
                updating ||
                selectedAlert.status !== "OPEN"
              }
              onClick={() => permissions.canAcknowledgeAlerts && handleAlertAction("acknowledge")}
            >
              <ShieldAlert size={17} />
              Acknowledge Alert
            </button>

            <button
              type="button"
              className="am-button am-resolve-button"
              hidden={!permissions.canResolveAlerts}
              style={
                !permissions.canResolveAlerts
                  ? { display: "none" }
                  : undefined
              }
              disabled={
                loading ||
                detailsLoading ||
                updating ||
                selectedAlert.status === "RESOLVED"
              }
              onClick={() => permissions.canResolveAlerts && handleAlertAction("resolve")}
            >
              <ShieldCheck size={17} />
              Resolve Alert
            </button>

            {updating && <span>Updating alert...</span>}
          </div>
        </section>
      )}
    </div>
  );
}
