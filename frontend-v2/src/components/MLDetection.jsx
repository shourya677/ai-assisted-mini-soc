import { usePermissions } from "../usePermissions.js";
import { useCallback, useEffect, useRef, useState } from "react";

import {
  Activity,
  AlertCircle,
  BrainCircuit,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Eye,
  FileUp,
  RefreshCw,
  Search,
  X,
} from "lucide-react";

import { api, isAbortError } from "../api";

import {
  presentError,
  presentMutationFailure,
  presentRefreshFailure,
  formatErrorMessage,
} from "../errorPresentation";
import "./MLDetection.css";

const PAGE_SIZE = 10;

const REQUIRED_COLUMNS = [
  "time",
  "source_user",
  "destination_user",
  "source_computer",
  "destination_computer",
  "authentication_type",
  "logon_type",
  "orientation",
  "success",
];

function formatNumber(value) {
  if (value === null || value === undefined) {
    return "—";
  }

  return Number(value).toLocaleString();
}

function formatScore(value) {
  if (value === null || value === undefined) {
    return "—";
  }

  const score = Number(value);

  return Number.isFinite(score)
    ? score.toFixed(6)
    : "—";
}

function formatFileSize(bytes) {
  if (bytes >= 1024 ** 3) {
    return `${(bytes / 1024 ** 3).toFixed(2)} GB`;
  }

  if (bytes >= 1024 ** 2) {
    return `${(bytes / 1024 ** 2).toFixed(2)} MB`;
  }

  return `${(bytes / 1024).toFixed(2)} KB`;
}

export default function MLDetection({
  onAnalysisComplete,
}) {
  const permissions = usePermissions();
  // ----------------------------------------------------------
  // STATE
  // ----------------------------------------------------------

  const [stats, setStats] = useState(null);
  const [storedAlerts, setAlerts] = useState([]);
  const [loadedQuery, setLoadedQuery] = useState(null);
  const [resourceFailures, setResourceFailures] = useState({});

  const [selectedFile, setSelectedFile] = useState(null);
  const [analysisResult, setAnalysisResult] = useState(null);

  const [analyzing, setAnalyzing] = useState(false);
  const [analysisError, setAnalysisError] = useState("");
  const [analysisWarning, setAnalysisWarning] = useState("");
  const [analysisRecoveryRequired, setAnalysisRecoveryRequired] = useState(false);
  const [analysisRecovering, setAnalysisRecovering] = useState(false);
  const [analysisOutcomeUnknown, setAnalysisOutcomeUnknown] = useState(false);

  const [sourceUser, setSourceUser] = useState("");
  const [sourceComputer, setSourceComputer] = useState("");

  const [filters, setFilters] = useState({
    sourceUser: "",
    sourceComputer: "",
  });

  const [page, setPage] = useState(0);
  const [storedHasNextPage, setHasNextPage] = useState(false);

  const currentQuery = JSON.stringify([
    filters.sourceUser,
    filters.sourceComputer,
    page,
  ]);

  const hasLoadedAlerts = loadedQuery === currentQuery;

  const alerts = hasLoadedAlerts ? storedAlerts : [];

  const hasNextPage = hasLoadedAlerts && storedHasNextPage;

  const [selectedAlert, setSelectedAlert] = useState(null);

  const [loading, setLoading] = useState(true);
  const [detailsLoading, setDetailsLoading] = useState(false);

  const [error, setError] = useState("");

  const fileInputRef = useRef(null);
  const analysisLock = useRef(false);
  const recoveryLock = useRef(false);
  const postAnalysisResetRef = useRef(null);
  const listRequestId = useRef(0);
  const detailRequestId = useRef(0);

  const mountedRef = useRef(false);
  const listControllerRef = useRef(null);
  const detailControllerRef = useRef(null);

  // Track component lifetime independently of filters.
  useEffect(() => {
    mountedRef.current = true;

    return () => {
      mountedRef.current = false;

      listRequestId.current += 1;
      detailRequestId.current += 1;

      const listController =
        listControllerRef.current;

      const detailController =
        detailControllerRef.current;

      listControllerRef.current = null;
      detailControllerRef.current = null;

      listController?.abort();
      detailController?.abort();
    };
  }, []);

  // ----------------------------------------------------------
  // LOAD ML ALERTS AND STATISTICS
  // ----------------------------------------------------------

  const loadMlData = useCallback(
    async (
      requestedFilters = filters,
      requestedPage = page,
      synchronizeDashboard = false
    ) => {
      if (!mountedRef.current) {
        return { cancelled: true, failed: [] };
      }

      const requestId = ++listRequestId.current;

      const previousController =
        listControllerRef.current;

      const controller = new AbortController();

      listControllerRef.current = controller;

      previousController?.abort();

      const { signal } = controller;

      const isCurrent = () =>
        mountedRef.current &&
        !signal.aborted &&
        requestId === listRequestId.current &&
        listControllerRef.current === controller;

      setLoading(true);
      setError("");

      try {
        // Start both ML reads before awaiting either.
        const statsPromise = api.mlAlertStats({
          signal,
        });

        const alertsPromise = api.listMlAlerts({
          sourceUser: requestedFilters.sourceUser,
          sourceComputer: requestedFilters.sourceComputer,
          limit: PAGE_SIZE + 1,
          offset: requestedPage * PAGE_SIZE,
          signal,
        });

        // Start the parent refresh in the same execution
        // turn so the API layer can share the statistics GET.
        const dashboardPromise = synchronizeDashboard
          ? (async () => {
              return onAnalysisComplete?.();
            })()
          : Promise.resolve(null);

        const [
          statsResult,
          alertsResult,
          dashboardResult,
        ] = await Promise.allSettled([
          statsPromise,
          alertsPromise,
          dashboardPromise,
        ]);

        if (!isCurrent()) {
          return { cancelled: true, failed: [] };
        }

        const failed = [];
        const successful = [];
        const cancelledResources = [];

        function recordFailure(resource, reason) {
          const presentation = presentError(reason, { signal });

          if (presentation.silent) {
            cancelledResources.push(resource);
            return;
          }

          failed.push(resource);

          setResourceFailures((previous) => ({
            ...previous,
            [resource]: presentation,
          }));
        }

        function recordSuccess(resource) {
          successful.push(resource);

          setResourceFailures((previous) => {
            const next = { ...previous };
            delete next[resource];
            return next;
          });
        }

        if (
          statsResult.status === "fulfilled" &&
          statsResult.value &&
          Number.isSafeInteger(statsResult.value.total) &&
          statsResult.value.total >= 0 &&
          Number.isSafeInteger(statsResult.value.unassessed) &&
          statsResult.value.unassessed >= 0
        ) {
          setStats(statsResult.value);
          recordSuccess("stats");
        } else {
          recordFailure(
            "stats",
            statsResult.status === "rejected"
              ? statsResult.reason
              : new Error("Invalid statistics response")
          );
        }

        if (
          alertsResult.status === "fulfilled" &&
          Array.isArray(alertsResult.value?.alerts)
        ) {
          const records = alertsResult.value.alerts;

          setHasNextPage(records.length > PAGE_SIZE);
          setAlerts(records.slice(0, PAGE_SIZE));

          setLoadedQuery(JSON.stringify([
            requestedFilters.sourceUser,
            requestedFilters.sourceComputer,
            requestedPage,
          ]));

          recordSuccess("alerts");

          if (
            records.length === 0 &&
            requestedPage > 0 &&
            !synchronizeDashboard
          ) {
            setPage((previous) =>
              Math.max(0, previous - 1)
            );
          }
        } else {
          recordFailure(
            "alerts",
            alertsResult.status === "rejected"
              ? alertsResult.reason
              : new Error("Invalid alert list response")
          );
        }

        if (synchronizeDashboard) {
          if (
            dashboardResult.status === "rejected" ||
            dashboardResult.value?.failed?.length > 0
          ) {
            failed.push("dashboard");
          } else if (
            dashboardResult.value?.cancelled?.includes("mlStats")
          ) {
            cancelledResources.push("dashboard");
          } else {
            successful.push("dashboard");
          }
        }

        return {
          cancelled: cancelledResources.length > 0,
          cancelledResources,
          failed,
          successful,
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
          stats: presentation,
          alerts: presentation,
        }));

        return {
          cancelled: false,
          failed: ["stats", "alerts"],
          successful: [],
        };
      } finally {
        if (
          mountedRef.current &&
          requestId === listRequestId.current &&
          listControllerRef.current === controller
        ) {
          listControllerRef.current = null;
          setLoading(false);
        }
      }
    },
    [filters, page, onAnalysisComplete]
  );

  useEffect(() => {
    let disposed = false;

    Promise.resolve().then(() => {
      if (disposed || !mountedRef.current) {
        return;
      }

      const coordinatedReset =
        postAnalysisResetRef.current;

      // A successful analysis explicitly refreshes the
      // reset query. Do not issue the same request again.
      if (
        coordinatedReset &&
        coordinatedReset.filters === filters &&
        coordinatedReset.page === page
      ) {
        postAnalysisResetRef.current = null;
        return;
      }

      postAnalysisResetRef.current = null;

      loadMlData();
    });

    return () => {
      disposed = true;
    };
  }, [loadMlData, filters, page]);


  // ----------------------------------------------------------
  // FILE SELECTION
  // ----------------------------------------------------------

  function handleFileSelection(event) {
    if (
      analysisLock.current ||
      recoveryLock.current ||
      analysisRecoveryRequired
    ) {
      return;
    }

    const file = event.target.files?.[0];

    setAnalysisError("");
    setAnalysisResult(null);

    if (!analysisOutcomeUnknown) {
      setAnalysisWarning("");
    }

    if (!file) {
      setSelectedFile(null);
      return;
    }

    if (!file.name.toLowerCase().endsWith(".csv")) {
      setSelectedFile(null);

      setAnalysisError(
        "Only CSV files are allowed for ML detection."
      );

      event.target.value = "";
      return;
    }

    if (file.size === 0) {
      setSelectedFile(null);
      setAnalysisError("The selected CSV file is empty.");

      event.target.value = "";
      return;
    }

    setSelectedFile(file);
  }

  function clearSelectedFile() {
    if (
      analysisLock.current ||
      recoveryLock.current ||
      analysisRecoveryRequired
    ) {
      return;
    }

    if (!analysisOutcomeUnknown) {
      setAnalysisWarning("");
    }

    setSelectedFile(null);
    setAnalysisError("");
    setAnalysisResult(null);

    if (fileInputRef.current) {
      fileInputRef.current.value = "";
    }
  }

  // ----------------------------------------------------------
  // RUN ML ANALYSIS
  // ----------------------------------------------------------

  async function handleAnalysis(event) {
    event.preventDefault();

    if (
      !mountedRef.current ||
      !selectedFile ||
      analysisLock.current ||
      recoveryLock.current ||
      analysisRecoveryRequired
    ) {
      return;
    }

    analysisLock.current = true;

    setAnalyzing(true);
    setAnalysisError("");
    setAnalysisResult(null);
    setAnalysisWarning("");
    setAnalysisOutcomeUnknown(false);
    setAnalysisRecoveryRequired(false);

    try {
      let result;

      // Keep upload failures separate from refresh failures.
      try {
        // Upload is intentionally not cancelled.
        result = await api.analyzeMlFile(selectedFile);

        if (
          result?.status !== "success" ||
          typeof result.filename !== "string" ||
          typeof result.model !== "string" ||
          ![
            result.records_processed,
            result.windows_analyzed,
            result.anomalies_detected,
            result.alerts_saved,
          ].every((value) =>
            Number.isSafeInteger(value) && value >= 0
          ) ||
          (
            result.features_used != null &&
            !Array.isArray(result.features_used)
          )
        ) {
          throw new Error("Unconfirmed analysis response");
        }
      } catch (err) {
        if (mountedRef.current) {
          const presentation = presentMutationFailure(err);

          if (presentation.outcomeUnknown) {
            setAnalysisOutcomeUnknown(true);
            setAnalysisRecoveryRequired(true);
            setAnalysisWarning(formatErrorMessage(presentation));
            closeAlertDetails();
          } else if (presentation.severity === "warning") {
            setAnalysisWarning(formatErrorMessage(presentation));
          } else if (!presentation.silent) {
            setAnalysisError(formatErrorMessage(presentation));
          }
        }

        return;
      }

      if (!mountedRef.current) {
        // Preserve parent synchronization if the child
        // is removed while analysis is processing.
        try {
          await onAnalysisComplete?.();
        } catch {
          // No mounted child is available for warnings.
        }

        return;
      }

      // Invalidate reads that began before the mutation.
      listRequestId.current += 1;

      const previousController =
        listControllerRef.current;

      listControllerRef.current = null;

      previousController?.abort();

      setAnalysisResult(result);

      closeAlertDetails();

      const resetFilters = {
        sourceUser: "",
        sourceComputer: "",
      };

      // Suppress the duplicate effect-driven refresh
      // for this exact reset query.
      postAnalysisResetRef.current = {
        filters: resetFilters,
        page: 0,
      };

      setSourceUser("");
      setSourceComputer("");
      setFilters(resetFilters);
      setPage(0);

      // Explicitly coordinate the child and parent reads.
      // The lock remains active until both finish.
      try {
        const refresh = await loadMlData(
          resetFilters,
          0,
          true
        );

        if (!mountedRef.current) {
          return;
        }

        const presentation = presentRefreshFailure({
          successful: refresh.successful ?? [],
          failed: refresh.failed ?? [],
          cancelled: refresh.cancelled
            ? ["ML resources"]
            : [],
          operationSucceeded: true,
        });

        if (!presentation.silent) {
          setAnalysisWarning(formatErrorMessage(presentation));
          setAnalysisRecoveryRequired(true);
        }
      } catch {
        if (mountedRef.current) {
          const presentation = presentRefreshFailure({
            failed: ["ML resources"],
            operationSucceeded: true,
          });

          setAnalysisWarning(formatErrorMessage(presentation));
          setAnalysisRecoveryRequired(true);
        }
      }
    } finally {
      analysisLock.current = false;

      if (mountedRef.current) {
        setAnalyzing(false);
      }
    }
  }


  // ----------------------------------------------------------
  // FILTERING
  // ----------------------------------------------------------

  async function handleMlRecovery() {
    if (
      !mountedRef.current ||
      !analysisRecoveryRequired ||
      analysisLock.current ||
      recoveryLock.current
    ) {
      return;
    }

    recoveryLock.current = true;
    setAnalysisRecovering(true);

    try {
      closeAlertDetails();

      const refresh = await loadMlData(
        filters,
        page,
        true
      );

      if (!mountedRef.current) {
        return;
      }

      if (
        refresh.cancelled ||
        refresh.failed?.length > 0 ||
        !refresh.successful?.includes("stats") ||
        !refresh.successful?.includes("alerts") ||
        !refresh.successful?.includes("dashboard")
      ) {
        setAnalysisWarning(
          analysisOutcomeUnknown
            ? "The analysis outcome remains uncertain. Recovery was incomplete. Refresh ML records before submitting again."
            : "Analysis succeeded, but recovery was incomplete. Refresh ML records without repeating the analysis."
        );

        return;
      }

      setAnalysisRecoveryRequired(false);

      setAnalysisWarning(
        analysisOutcomeUnknown
          ? "The original analysis outcome remains uncertain. ML records have been refreshed. Review the records before submitting another analysis."
          : ""
      );
    } catch {
      if (mountedRef.current) {
        setAnalysisWarning(
          analysisOutcomeUnknown
            ? "The analysis outcome remains uncertain. Recovery failed. Refresh ML records before submitting again."
            : "Analysis succeeded, but recovery failed. Refresh ML records without repeating the analysis."
        );
      }
    } finally {
      recoveryLock.current = false;

      if (mountedRef.current) {
        setAnalysisRecovering(false);
      }
    }
  }

  function closeAlertDetails() {
    detailRequestId.current += 1;

    const controller =
      detailControllerRef.current;

    detailControllerRef.current = null;

    controller?.abort();

    setSelectedAlert(null);
    setDetailsLoading(false);
  }

  function handleSearch(event) {
    event.preventDefault();

    closeAlertDetails();
    setPage(0);

    setFilters({
      sourceUser: sourceUser.trim(),
      sourceComputer: sourceComputer.trim(),
    });
  }

  function resetFilters() {
    setSourceUser("");
    setSourceComputer("");

    setFilters({
      sourceUser: "",
      sourceComputer: "",
    });

    setPage(0);
    closeAlertDetails();
  }

  // ----------------------------------------------------------
  // INDIVIDUAL ML ALERT DETAILS
  // ----------------------------------------------------------

  async function handleViewAlert(alertId) {
    if (!mountedRef.current) {
      return;
    }

    const requestId = ++detailRequestId.current;

    const previousController =
      detailControllerRef.current;

    const controller = new AbortController();

    detailControllerRef.current = controller;

    previousController?.abort();

    const { signal } = controller;

    setDetailsLoading(true);
    setSelectedAlert(null);
    setError("");

    try {
      const alert = await api.mlAlertById(
        alertId,
        { signal }
      );

      if (
        mountedRef.current &&
        !signal.aborted &&
        requestId === detailRequestId.current &&
        detailControllerRef.current === controller
      ) {
        setSelectedAlert(alert);
      }
    } catch (err) {
      if (
        !mountedRef.current ||
        signal.aborted ||
        isAbortError(err) ||
        requestId !== detailRequestId.current ||
        detailControllerRef.current !== controller
      ) {
        return;
      }

      const presentation = presentError(err, { signal });

      if (!presentation.silent) {
        setError(formatErrorMessage(presentation));
      }
    } finally {
      if (
        mountedRef.current &&
        requestId === detailRequestId.current &&
        detailControllerRef.current === controller
      ) {
        detailControllerRef.current = null;

        setDetailsLoading(false);
      }
    }
  }

  function changePage(nextPage) {
    closeAlertDetails();
    setPage(nextPage);
  }

  // ----------------------------------------------------------
  // USER INTERFACE
  // ----------------------------------------------------------

  return (
    <section className="ml-detection">

      {/* PAGE HEADER */}

      <div className="ml-page-header">
        <div className="ml-page-title">
          <BrainCircuit size={30} />

          <div>
            <h2>ML Threat Detection</h2>

            <p>
              Machine learning-based authentication
              anomaly detection
            </p>
          </div>
        </div>

        <button
          type="button"
          className="ml-button"
          onClick={() => loadMlData()}
          disabled={loading || analyzing || analysisRecovering}
        >
          <RefreshCw
            size={16}
            className={loading ? "spin" : ""}
          />

          Refresh
        </button>
      </div>

      {Object.keys(resourceFailures).length > 0 && (
        <div
          className="ml-message"
          role={stats || hasLoadedAlerts ? "status" : "alert"}
          style={{
            color: "var(--ml-warning)",
            borderColor: "rgba(245, 158, 11, 0.3)",
            background: "rgba(245, 158, 11, 0.08)",
          }}
        >
          <AlertCircle size={18} />

          <div>
            <strong>ML records could not be fully refreshed</strong>

            {Object.entries(resourceFailures).map(
              ([resource, presentation]) => (
                <p key={resource}>
                  {resource === "stats" ? "ML statistics" : "ML alerts"}
                  {": "}
                  {(resource === "stats" ? Boolean(stats) : hasLoadedAlerts)
                    ? "Previously loaded data may be outdated. "
                    : "Data unavailable. "}
                  {formatErrorMessage(presentation)}
                </p>
              )
            )}
          </div>
        </div>
      )}

      {/* SUMMARY CARDS */}

      <div className="ml-summary-grid">

        <div className="ml-summary-card">
          <Activity size={22} />

          <span>Total ML Alerts</span>

          <strong>
            {formatNumber(stats?.total)}
          </strong>

          <small>
            {resourceFailures.stats
              ? stats
                ? "Previously loaded statistics"
                : "Statistics unavailable"
              : "Stored anomaly records"}
          </small>
        </div>

        <div className="ml-summary-card ml-orange">
          <AlertCircle size={22} />

          <span>Unassessed Alerts</span>

          <strong>
            {formatNumber(stats?.unassessed)}
          </strong>

          <small>
            {resourceFailures.stats
              ? stats
                ? "Previously loaded statistics"
                : "Statistics unavailable"
              : "Awaiting assessment"}
          </small>
        </div>

        <div className="ml-summary-card">
          <BrainCircuit size={22} />

          <span>Detection Model</span>

          <strong className="ml-model-name">
            Isolation Forest
          </strong>

          <small>Unsupervised learning</small>
        </div>

        <div className="ml-summary-card">
          <FileUp size={22} />

          <span>Input Format</span>

          <strong>CSV</strong>

          <small>Authentication datasets</small>
        </div>

      </div>

      {/* CSV UPLOAD */}

      <div
        className="panel ml-upload-panel"
        hidden={!permissions.canAnalyzeML}
        style={
          !permissions.canAnalyzeML
            ? { display: "none" }
            : undefined
        }
      >

        <div className="panel-heading">
          <div>
            <h3>Authentication Dataset Analysis</h3>

            <p>
              Upload authentication records for ML
              anomaly detection
            </p>
          </div>

          <BrainCircuit size={22} />
        </div>

        <form onSubmit={(event) => {
          if (!permissions.canAnalyzeML) {
            event.preventDefault();
            return;
          }
          return handleAnalysis(event);
        }}>

          <label
            className="ml-upload-zone"
            htmlFor="ml-csv-file"
          >
            <FileUp size={34} />

            <strong>
              {selectedFile
                ? selectedFile.name
                : "Choose an authentication CSV"}
            </strong>

            <span>
              {selectedFile
                ? formatFileSize(selectedFile.size)
                : "Click to browse your computer"}
            </span>

            <input
              ref={fileInputRef}
              id="ml-csv-file"
              name="ml_csv_file"
              type="file"
              accept=".csv"
              onChange={handleFileSelection}
              disabled={
                analyzing ||
                analysisRecovering ||
                analysisRecoveryRequired
              }
            />
          </label>

          <details className="ml-format-details">

            <summary>Required CSV format</summary>

            <p>
              The CSV must include the following
              column headers:
            </p>

            <div className="ml-column-list">
              {REQUIRED_COLUMNS.map((column) => (
                <code key={column}>{column}</code>
              ))}
            </div>

            <p>
              Uploading the same file again runs a new
              analysis. Previous successful alerts for
              that file are replaced only after the
              new analysis succeeds.
            </p>

          </details>

          {analysisError && (
            <div className="ml-message ml-error" role="alert">
              <AlertCircle size={18} />

              <span>{analysisError}</span>
            </div>
          )}

          {analysisWarning && (
            <div
              className="ml-message"
              role="status"
              style={{
                color: "var(--ml-warning)",
                borderColor: "rgba(245, 158, 11, 0.3)",
                background: "rgba(245, 158, 11, 0.08)",
              }}
            >
              <AlertCircle size={18} />

              <div>
                <strong>
                  {analysisOutcomeUnknown
                    ? "Analysis outcome uncertain"
                    : "ML analysis warning"}
                </strong>

                <p>{analysisWarning}</p>

                {analysisRecoveryRequired && (
                  <button
                    type="button"
                    className="ml-button"
                    onClick={handleMlRecovery}
                    disabled={analyzing || analysisRecovering}
                  >
                    <RefreshCw
                      size={16}
                      className={analysisRecovering ? "spin" : ""}
                    />

                    {analysisRecovering
                      ? "Refreshing ML records..."
                      : "Refresh affected ML records"}
                  </button>
                )}
              </div>
            </div>
          )}

          <div className="ml-upload-actions">

            <button
              type="submit"
              className="ml-button ml-primary-button"
              disabled={
                !selectedFile ||
                analyzing ||
                analysisRecovering ||
                analysisRecoveryRequired
              }
            >
              {analyzing ? (
                <>
                  <RefreshCw
                    size={17}
                    className="spin"
                  />

                  Analyzing Dataset...
                </>
              ) : (
                <>
                  <Activity size={17} />

                  Run ML Analysis
                </>
              )}
            </button>

            {selectedFile && (
              <button
                type="button"
                className="ml-button"
                onClick={clearSelectedFile}
                disabled={
                  analyzing ||
                  analysisRecovering ||
                  analysisRecoveryRequired
                }
              >
                <X size={16} />

                Clear
              </button>
            )}

          </div>

          {analyzing && (
            <div className="ml-processing" role="status">
              <div className="ml-progress-track">
                <div className="ml-progress-indicator" />
              </div>

              <p>
                Uploading and processing authentication
                records. Large datasets may take several
                minutes. Keep the application open.
              </p>
            </div>
          )}

        </form>

      </div>

      {/* ANALYSIS RESULTS */}

      {analysisResult && (
        <div className="panel ml-results-panel">

          <div className="panel-heading">
            <div>
              <h3>ML Analysis Results</h3>

              <p>{analysisResult.filename}</p>
            </div>

            <CheckCircle2
              size={24}
              className="ml-success-icon"
            />
          </div>

          <div className="ml-message ml-success" role="status">
            Analysis completed successfully.
          </div>

          <div className="ml-result-grid">

            {[
              [
                "Records Processed",
                analysisResult.records_processed,
              ],
              [
                "Windows Analyzed",
                analysisResult.windows_analyzed,
              ],
              [
                "Anomalies Detected",
                analysisResult.anomalies_detected,
              ],
              [
                "Alerts Saved",
                analysisResult.alerts_saved,
              ],
            ].map(([label, value]) => (
              <div
                className="ml-result-card"
                key={label}
              >
                <span>{label}</span>

                <strong>{formatNumber(value)}</strong>
              </div>
            ))}

          </div>

          <div className="ml-features">

            <h4>
              Model: {analysisResult.model}
            </h4>

            <p>Features used during prediction</p>

            <div className="ml-column-list">
              {(analysisResult.features_used ?? []).map(
                (feature) => (
                  <code key={feature}>{feature}</code>
                )
              )}
            </div>

          </div>

        </div>
      )}

      {/* ML ALERT TABLE */}

      <div className="panel ml-alerts-panel">

        <div className="panel-heading">
          <div>
            <h3>Detected ML Anomalies</h3>

            <p>
              Investigate unusual authentication behaviour
            </p>
          </div>

          <Activity size={22} />
        </div>

        {/* SEARCH FILTERS */}

        <form
          className="ml-filter-bar"
          onSubmit={handleSearch}
        >
          <input
            id="ml-source-user"
            name="source_user"
            type="text"
            placeholder="Source user"
            aria-label="Source user"
            value={sourceUser}
            onChange={(event) =>
              setSourceUser(event.target.value)
            }
            disabled={analyzing || analysisRecovering}
          />

          <input
            id="ml-source-computer"
            name="source_computer"
            type="text"
            placeholder="Source computer"
            aria-label="Source computer"
            value={sourceComputer}
            onChange={(event) =>
              setSourceComputer(event.target.value)
            }
            disabled={analyzing || analysisRecovering}
          />

          <button
            type="submit"
            className="ml-button ml-primary-button"
            disabled={loading || analyzing}
          >
            <Search size={16} />

            Search
          </button>

          <button
            type="button"
            className="ml-button"
            onClick={resetFilters}
            disabled={analyzing || analysisRecovering}
          >
            Reset Filters
          </button>
        </form>

        {error && (
          <div className="ml-message ml-error" role="alert">
            <AlertCircle size={18} />

            <span>{error}</span>
          </div>
        )}

        {loading ? (
          <div className="ml-empty-state">
            <RefreshCw size={25} className="spin" />

            <p>Loading ML alerts...</p>
          </div>
        ) : !hasLoadedAlerts ? (
          <div className="ml-empty-state">
            <AlertCircle size={24} />
            <p>ML alerts are unavailable for the current query.</p>
            <p>Refresh ML records to try again.</p>
          </div>
        ) : alerts.length === 0 && resourceFailures.alerts ? (
          <div className="ml-empty-state">
            <AlertCircle size={24} />
            <p>Current ML records could not be verified.</p>
            <p>The last successful request returned no matching alerts.</p>
          </div>
        ) : alerts.length === 0 ? (
          <div className="ml-empty-state">
            <Activity size={28} />

            <p>No matching ML alerts found.</p>
          </div>
        ) : (
          <div className="table-wrap">

            <table className="alerts-table ml-alert-table">

              <thead>
                <tr>
                  <th>ID</th>
                  <th>Source User</th>
                  <th>Source Computer</th>
                  <th>Anomaly Score</th>
                  <th>Severity</th>
                  <th>Created At</th>
                  <th>Action</th>
                </tr>
              </thead>

              <tbody>
                {alerts.map((alert) => (
                  <tr key={alert.id}>

                    <td>#{alert.id}</td>

                    <td>{alert.source_user}</td>

                    <td>{alert.source_computer}</td>

                    <td className="ml-score">
                      {formatScore(alert.anomaly_score)}
                    </td>

                    <td>
                      <span className="ml-severity-badge">
                        {alert.severity}
                      </span>
                    </td>

                    <td>{alert.created_at}</td>

                    <td>
                      <button
                        type="button"
                        className="ml-button ml-view-button"
                        onClick={() =>
                          handleViewAlert(alert.id)
                        }
                        disabled={detailsLoading || analyzing || analysisRecovering}
                      >
                        <Eye size={15} />

                        Details
                      </button>
                    </td>

                  </tr>
                ))}
              </tbody>

            </table>

          </div>
        )}

        {/* PAGINATION */}

        <div className="ml-pagination">

          <span>
            {loading
              ? "Loading..."
              : !hasLoadedAlerts
                ? "Records unavailable"
                : alerts.length > 0
                  ? `${resourceFailures.alerts ? "Previously loaded: " : "Showing "}${page * PAGE_SIZE + 1}–${
                      page * PAGE_SIZE + alerts.length
                    }`
                  : resourceFailures.alerts
                    ? "Previous result: 0 records (unverified)"
                    : "0 records"}
          </span>

          <div className="ml-pagination-controls">

            <button
              type="button"
              className="ml-button"
              onClick={() => changePage(page - 1)}
              disabled={page === 0 || loading || analyzing || analysisRecovering}
            >
              <ChevronLeft size={16} />

              Previous
            </button>

            <span>Page {page + 1}</span>

            <button
              type="button"
              className="ml-button"
              onClick={() => changePage(page + 1)}
              disabled={!hasNextPage || loading || analyzing || analysisRecovering}
            >
              Next

              <ChevronRight size={16} />
            </button>

          </div>

        </div>

      </div>

      {/* INDIVIDUAL ALERT DETAILS */}

      {detailsLoading && (
        <div className="panel ml-empty-state">
          <RefreshCw size={24} className="spin" />

          <p>Loading anomaly details...</p>
        </div>
      )}

      {selectedAlert && (
        <div className="panel ml-details-panel">

          <div className="panel-heading">
            <div>
              <h3>ML Alert #{selectedAlert.id}</h3>

              <p>Authentication anomaly details</p>
            </div>

            <button
              type="button"
              className="ml-button"
              onClick={closeAlertDetails}
              aria-label="Close alert details"
            >
              <X size={18} />
            </button>
          </div>

          <div className="ml-details-grid">

            {[
              [
                "Source User",
                selectedAlert.source_user,
              ],
              [
                "Source Computer",
                selectedAlert.source_computer,
              ],
              [
                "Anomaly Score",
                formatScore(selectedAlert.anomaly_score),
              ],
              [
                "Severity",
                selectedAlert.severity,
              ],
              [
                "Window Start",
                selectedAlert.window_start,
              ],
              [
                "Created At",
                selectedAlert.created_at,
              ],
              [
                "Processing Run ID",
                selectedAlert.processing_run_id ??
                  "Legacy record",
              ],
            ].map(([label, value]) => (
              <div
                className="ml-detail-item"
                key={label}
              >
                <span>{label}</span>

                <strong>{value ?? "—"}</strong>
              </div>
            ))}

          </div>

          <div className="ml-evidence">

            <h4>Detection Evidence</h4>

            <p>{selectedAlert.message}</p>

          </div>

          <div className="ml-assessment-note">
            <AlertCircle size={19} />

            <p>
              An ML anomaly indicates unusual behaviour,
              not a confirmed security incident.
              The anomaly score is not a probability
              or an assigned threat severity.
              Analyst investigation is required.
            </p>
          </div>

        </div>
      )}

    </section>
  );
}
