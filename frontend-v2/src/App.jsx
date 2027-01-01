import { usePermissions } from "./usePermissions.js";
import { useAuth } from "./useAuth.js";

import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import {
  Activity,
  AlertCircle,
  ClipboardList,
  FileSearch,
  Gauge,
  LayoutDashboard,
  Menu,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Upload,
  X,
} from "lucide-react";

import { api, isAbortError } from "./api";

import {
  presentError,
  presentRefreshFailure,
  presentMutationFailure,
  formatErrorMessage,
} from "./errorPresentation.js";

import {
  DASHBOARD_RESOURCES,
  REFRESH_GROUPS,
  normalizeResources,
  fetchDashboardResource,
  mergeDashboardData,
} from "./dashboardResources.js";
import "./App.css";

const AlertManagement = lazy(
  () => import("./components/AlertManagement")
);

const MLDetection = lazy(
  () => import("./components/MLDetection")
);

const DashboardCharts = lazy(
  () => import("./components/DashboardCharts")
);

const navigation = [
  { label: "Overview", icon: LayoutDashboard, group: "MAIN" },
  { label: "Security Alerts", icon: ShieldAlert, group: "MAIN" },
  { label: "Incidents", icon: ClipboardList, group: "MAIN" },
  { label: "Log Analyzer", icon: FileSearch, group: "OPERATIONS" },
  { label: "ML Detection", icon: Activity, group: "OPERATIONS" },
];

const severityColors = {
  HIGH: "#f07880",
  MEDIUM: "#efb65e",
  LOW: "#4fc6e9",
};

const allowedExtensions = [".log", ".txt", ".csv", ".json"];
const EMPTY_ALERTS = [];

function App() {
  const permissions = usePermissions();
  const { user } = useAuth();
  const [activePage, setActivePage] = useState("Overview");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const menuButtonRef = useRef(null);
  const sidebarCloseRef = useRef(null);

  const closeSidebar = useCallback(() => {
    setSidebarOpen(false);
    if (window.matchMedia("(max-width: 760px)").matches) {
      menuButtonRef.current?.focus();
    }
  }, []);

  useEffect(() => {
    if (!sidebarOpen) return;

    const media = window.matchMedia("(max-width: 760px)");

    if (media.matches) {
      sidebarCloseRef.current?.focus();
    }

    const handleKeyDown = (event) => {
      if (event.key === "Escape" && media.matches) {
        event.preventDefault();
        closeSidebar();
      }
    };

    const handleResize = (event) => {
      if (!event.matches) {
        setSidebarOpen(false);
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    media.addEventListener("change", handleResize);

    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      media.removeEventListener("change", handleResize);
    };
  }, [sidebarOpen, closeSidebar]);

  const [mlVisited, setMlVisited] = useState(false);

  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [resourceFailures, setResourceFailures] = useState({});

  // Log Analyzer states
  const [selectedLogFile, setSelectedLogFile] = useState(null);
  const [analysisResult, setAnalysisResult] = useState(null);
  const [analysisError, setAnalysisError] = useState("");
  const [analyzing, setAnalyzing] = useState(false);

  const [analysisWarning, setAnalysisWarning] = useState("");
  const [analysisRecoveryRequired, setAnalysisRecoveryRequired] =
    useState(false);
  const [analysisRecovering, setAnalysisRecovering] =
    useState(false);
  const [analysisOutcomeUnknown, setAnalysisOutcomeUnknown] =
    useState(false);

  const logRecoveryLockRef = useRef(false);

  const logAnalysisLockRef = useRef(false);

  // Incident Management states
  const [selectedIncidentId, setSelectedIncidentId] = useState(null);
  const [incidentUpdatingId, setIncidentUpdatingId] = useState(null);
  const [incidentError, setIncidentError] = useState("");
  const [incidentWarning, setIncidentWarning] = useState("");
  const [incidentSuccess, setIncidentSuccess] = useState("");

  // Incident mutation lifecycle
  const incidentMutationLockRef = useRef(false);

  const incidentRefreshInterruptedRef = useRef(false);

  // Dashboard request lifecycle
  const dashboardMountedRef = useRef(false);

  const dashboardControllersRef = useRef(new Map());

  const dashboardFullRefreshIdRef = useRef(0);

  const refreshDashboard = useCallback(
    async (resources = DASHBOARD_RESOURCES) => {
      const requestedResources =
        normalizeResources(resources);

      if (
        !dashboardMountedRef.current ||
        requestedResources.length === 0
      ) {
        return {
          successful: [],
          failed: [],
          cancelled: [],
        };
      }

      const controllers =
        dashboardControllersRef.current;

      const results = await Promise.all(
        requestedResources.map(async (resource) => {
          // Track overlapping incident reads so they can be
          // reconciled after an incident mutation completes.
          if (
            resource === "incidents" &&
            incidentMutationLockRef.current
          ) {
            incidentRefreshInterruptedRef.current = true;
          }

          const previousController =
            controllers.get(resource);

          const controller =
            new AbortController();

          controllers.set(resource, controller);

          previousController?.abort();

          const { signal } = controller;

          const isCurrent = () =>
            dashboardMountedRef.current &&
            !signal.aborted &&
            controllers.get(resource) === controller;

          try {
            const result =
              await fetchDashboardResource(
                resource,
                { signal }
              );

            if (!isCurrent()) {
              return {
                resource,
                status: "cancelled",
              };
            }

            setData((previousData) =>
              mergeDashboardData(
                previousData,
                {
                  [resource]: result,
                }
              )
            );

            setResourceFailures((previousFailures) => {
              if (!Object.hasOwn(previousFailures, resource)) {
                return previousFailures;
              }

              const nextFailures = { ...previousFailures };
              delete nextFailures[resource];
              return nextFailures;
            });

            return {
              resource,
              status: "fulfilled",
            };
          } catch (err) {
            if (
              !isCurrent() ||
              isAbortError(err)
            ) {
              return {
                resource,
                status: "cancelled",
              };
            }

            const presentation = presentError(err, { signal });

            if (presentation.silent) {
              return {
                resource,
                status: "cancelled",
              };
            }

            setResourceFailures((previousFailures) => ({
              ...previousFailures,
              [resource]: presentation,
            }));

            return {
              resource,
              status: "rejected",
              presentation,
              message: formatErrorMessage(presentation),
            };
          } finally {
            if (
              controllers.get(resource) ===
              controller
            ) {
              controllers.delete(resource);
            }
          }
        })
      );

      return {
        successful: results
          .filter(
            (result) =>
              result.status === "fulfilled"
          )
          .map((result) => result.resource),

        failed: results.filter(
          (result) =>
            result.status === "rejected"
        ),

        cancelled: results
          .filter(
            (result) =>
              result.status === "cancelled"
          )
          .map((result) => result.resource),
      };
    },
    []
  );

  // Refresh only resources affected by security alert mutations.
  const refreshSecurityDashboard = useCallback(async () => {
    const result = await refreshDashboard(
      REFRESH_GROUPS.SECURITY
    );

    if (result.failed.length > 0) {
      throw new Error(
        result.failed
          .map(({ resource, message }) =>
            `${resource}: ${message}`
          )
          .join("; ")
      );
    }

    return result;
  }, [refreshDashboard]);

  // Refresh only resources affected by ML analysis.
  const refreshMlDashboard = useCallback(async () => {
    const result = await refreshDashboard(
      REFRESH_GROUPS.ML
    );

    if (result.failed.length > 0) {
      throw new Error(
        result.failed
          .map(({ resource, message }) =>
            `${resource}: ${message}`
          )
          .join("; ")
      );
    }

    return result;
  }, [refreshDashboard]);

  // Preserve full dashboard refresh behaviour.
  const loadDashboard = useCallback(async () => {
    if (!dashboardMountedRef.current) {
      return;
    }

    const refreshId =
      ++dashboardFullRefreshIdRef.current;

    setLoading(true);
    setError(null);

    try {
      const result = await refreshDashboard(
        REFRESH_GROUPS.ALL
      );

      if (
        !dashboardMountedRef.current ||
        dashboardFullRefreshIdRef.current !==
          refreshId
      ) {
        return result;
      }

      return result;
    } catch (err) {
      if (
        dashboardMountedRef.current &&
        dashboardFullRefreshIdRef.current ===
          refreshId &&
        !isAbortError(err)
      ) {
        const presentation = presentError(err);

        if (!presentation.silent) {
          setError(presentation);
        }
      }
    } finally {
      if (
        dashboardMountedRef.current &&
        dashboardFullRefreshIdRef.current ===
          refreshId
      ) {
        setLoading(false);
      }
    }
  }, [refreshDashboard]);

  // Track dashboard lifetime and cancel pending reads.
  useEffect(() => {
    dashboardMountedRef.current = true;

    let disposed = false;

    const controllers =
      dashboardControllersRef.current;

    Promise.resolve().then(() => {
      if (!disposed) {
        loadDashboard();
      }
    });

    return () => {
      disposed = true;

      dashboardMountedRef.current = false;

      dashboardFullRefreshIdRef.current += 1;

      const pendingControllers = [
        ...controllers.values(),
      ];

      controllers.clear();

      for (const controller of pendingControllers) {
        controller.abort();
      }
    };
  }, [loadDashboard]);

  // Handle file selection
  const handleFileSelection = (event) => {
    if (
      !dashboardMountedRef.current ||
      logAnalysisLockRef.current
    ) {
      return;
    }

    const file = event.target.files?.[0];

    if (!file) {
      return;
    }

    setAnalysisWarning("");

    const lastDot = file.name.lastIndexOf(".");

    const extension =
      lastDot >= 0
        ? file.name.slice(lastDot).toLowerCase()
        : "";

    if (!allowedExtensions.includes(extension)) {
      setSelectedLogFile(null);
      setAnalysisResult(null);

      setAnalysisError(
        "Unsupported file type. Upload a .log, .txt, .csv, or .json file."
      );

      event.target.value = "";

      return;
    }

    if (file.size === 0) {
      setSelectedLogFile(null);
      setAnalysisResult(null);

      setAnalysisError(
        "The selected file is empty."
      );

      event.target.value = "";

      return;
    }

    setSelectedLogFile(file);
    setAnalysisResult(null);
    setAnalysisError("");
  };

  // Upload and analyze selected log file
  const handleLogAnalysis = async (event) => {
    event.preventDefault();

    if (
      !dashboardMountedRef.current ||
      logAnalysisLockRef.current ||
      logRecoveryLockRef.current ||
      analysisRecoveryRequired
    ) {
      return;
    }

    if (!selectedLogFile) {
      setAnalysisError("Please select a log file first.");
      return;
    }

    const file = selectedLogFile;

    logAnalysisLockRef.current = true;

    setAnalyzing(true);
    setAnalysisError("");
    setAnalysisWarning("");
    setAnalysisResult(null);
    setAnalysisRecoveryRequired(false);
    setAnalysisOutcomeUnknown(false);

    try {
      let result;
      let requestStarted = false;

      // Synchronous API validation errors occur before
      // the asynchronous HTTP request is returned.
      try {
        const pendingRequest = api.analyzeLogFile(file);

        requestStarted = true;

        result = await pendingRequest;
      } catch (err) {
        if (!dashboardMountedRef.current) {
          return;
        }

        const presentation = presentMutationFailure(
          err,
          { requestStarted }
        );

        if (presentation.silent) {
          return;
        }

        const message = formatErrorMessage(presentation);

        if (
          presentation.outcomeUnknown ||
          presentation.severity === "warning"
        ) {
          setAnalysisWarning(
            `${presentation.title}. ${message}`
          );

          if (presentation.outcomeUnknown) {
            setAnalysisRecoveryRequired(true);
            setAnalysisOutcomeUnknown(true);
          }
        } else {
          setAnalysisError(message);
        }

        return;
      }

      if (!dashboardMountedRef.current) {
        return;
      }

      // Preserve the confirmed analysis response even
      // when subsequent dashboard synchronization fails.
      setAnalysisResult(result);

      try {
        const refreshResult = await refreshDashboard(
          REFRESH_GROUPS.LOG_ANALYSIS
        );

        if (!dashboardMountedRef.current) {
          return;
        }

        const presentation = presentRefreshFailure({
          successful: refreshResult.successful,
          failed: refreshResult.failed,
          cancelled: refreshResult.cancelled,
          operationSucceeded: true,
        });

        if (!presentation.silent) {
          setAnalysisWarning(
            formatErrorMessage(presentation)
          );

          setAnalysisRecoveryRequired(true);
        }
      } catch {
        if (dashboardMountedRef.current) {
          const presentation = presentRefreshFailure({
            failed: REFRESH_GROUPS.LOG_ANALYSIS,
            operationSucceeded: true,
          });

          setAnalysisWarning(
            formatErrorMessage(presentation)
          );

          setAnalysisRecoveryRequired(true);
        }
      }
    } finally {
      logAnalysisLockRef.current = false;

      if (dashboardMountedRef.current) {
        setAnalyzing(false);
      }
    }
  };

  // Recovery refreshes affected records without
  // submitting the selected log file again.
  const handleLogRecovery = async () => {
    if (
      !dashboardMountedRef.current ||
      logAnalysisLockRef.current ||
      logRecoveryLockRef.current
    ) {
      return;
    }

    logRecoveryLockRef.current = true;
    setAnalysisRecovering(true);

    try {
      const refreshResult = await refreshDashboard(
        REFRESH_GROUPS.LOG_ANALYSIS
      );

      if (!dashboardMountedRef.current) {
        return;
      }

      if (
        refreshResult.failed.length > 0 ||
        refreshResult.cancelled.length > 0
      ) {
        setAnalysisWarning(
          analysisOutcomeUnknown
            ? "The analysis outcome remains uncertain. Some affected records could not be refreshed. Verify the current state before submitting the file again."
            : "Log analysis succeeded, but some affected records could not be refreshed. Refresh the records without repeating the completed analysis."
        );

        return;
      }

      setAnalysisRecoveryRequired(false);

      if (analysisOutcomeUnknown) {
        setAnalysisWarning(
          "Affected records have been refreshed. The previous analysis outcome remains uncertain. Review alerts and incidents before deciding whether to submit the file again."
        );
      } else {
        setAnalysisWarning("");
      }
    } catch {
      if (dashboardMountedRef.current) {
        setAnalysisWarning(
          analysisOutcomeUnknown
            ? "The analysis outcome remains uncertain and recovery refresh failed. Verify affected records before submitting the file again."
            : "Log analysis succeeded, but recovery refresh failed. Refresh affected records without repeating the analysis."
        );
      }
    } finally {
      logRecoveryLockRef.current = false;

      if (dashboardMountedRef.current) {
        setAnalysisRecovering(false);
      }
    }
  };

  // Update incident status through the backend API
  const handleIncidentStatusChange = async (
    incidentId,
    newStatus
  ) => {
    if (
      !dashboardMountedRef.current ||
      incidentMutationLockRef.current
    ) {
      return;
    }

    const allowedStatuses = [
      "OPEN",
      "INVESTIGATING",
      "RESOLVED",
    ];

    if (
      typeof incidentId !== "string" ||
      !incidentId.trim() ||
      !allowedStatuses.includes(newStatus)
    ) {
      setIncidentSuccess("");
      setIncidentError(
        "Invalid incident ID or status."
      );
      return;
    }

    const currentIncident =
      data?.incidents?.incidents?.find(
        (incident) =>
          incident.incident_id === incidentId
      );

    if (!currentIncident) {
      setIncidentSuccess("");
      setIncidentError(
        "The selected incident is no longer available."
      );
      return;
    }

    if (currentIncident.status === newStatus) {
      return;
    }

    if (resourceFailures.incidents) {
      setIncidentSuccess("");
      setIncidentError(
        "Incident records may be outdated. Refresh incidents before updating their status."
      );
      return;
    }

    // Acquire a synchronous lock before any asynchronous work.
    incidentMutationLockRef.current = true;

    incidentRefreshInterruptedRef.current = false;

    setIncidentUpdatingId(incidentId);
    setIncidentError("");
    setIncidentWarning("");
    setIncidentSuccess("");

    const invalidateIncidentRead = () => {
      const controllers =
        dashboardControllersRef.current;

      const controller =
        controllers.get("incidents");

      if (!controller) {
        return;
      }

      incidentRefreshInterruptedRef.current = true;

      controllers.delete("incidents");

      controller.abort();
    };

    let mutationConfirmed = false;
    let needsReconciliation = false;

    try {
      // Cancel incident reads started before the mutation.
      invalidateIncidentRead();

      let result;

      try {
        result = await api.updateIncidentStatus(
          incidentId,
          newStatus
        );
      } catch (err) {
        // A failed client request does not necessarily mean
        // the backend rejected the incident mutation.
        const presentation = presentMutationFailure(
          err,
          { requestStarted: true }
        );

        // Preserve targeted reconciliation after failure.
        needsReconciliation = true;

        if (
          dashboardMountedRef.current &&
          !presentation.silent
        ) {
          const message = formatErrorMessage(presentation);

          if (
            presentation.outcomeUnknown ||
            presentation.severity === "warning"
          ) {
            setIncidentWarning(
              `${presentation.title}. ${message}`
            );
          } else {
            setIncidentError(message);
          }
        }

        return;
      }

      // Invalidate reads that started while PATCH was pending.
      invalidateIncidentRead();

      if (!dashboardMountedRef.current) {
        return;
      }

      const updatedIncident = result?.incident;

      // Validate the authoritative response before merging.
      if (
        !updatedIncident ||
        updatedIncident.incident_id !== incidentId ||
        !allowedStatuses.includes(
          updatedIncident.status
        )
      ) {
        needsReconciliation = true;

        const presentation = presentMutationFailure(
          new Error("Unexpected incident response."),
          { requestStarted: true }
        );

        setIncidentWarning(
          "The server returned an unexpected incident response. " +
            `${presentation.title}. ` +
            formatErrorMessage(presentation)
        );

        return;
      }

      mutationConfirmed = true;

      setData((previousData) => {
        const previousIncidents =
          previousData?.incidents?.incidents;

        if (!Array.isArray(previousIncidents)) {
          return previousData;
        }

        return {
          ...previousData,

          incidents: {
            ...previousData.incidents,

            incidents: previousIncidents.map(
              (incident) =>
                incident.incident_id === incidentId
                  ? updatedIncident
                  : incident
            ),
          },
        };
      });

      setIncidentSuccess(
        `Incident ${incidentId} updated to ${updatedIncident.status}.`
      );
    } finally {
      // Also invalidate reads when the mutation fails.
      invalidateIncidentRead();

      const shouldReconcile =
        needsReconciliation ||
        incidentRefreshInterruptedRef.current;

      try {
        // Only refresh incidents if an overlapping read was
        // interrupted or the mutation outcome is uncertain.
        if (
          shouldReconcile &&
          dashboardMountedRef.current
        ) {
          const refreshResult =
            await refreshDashboard(
              REFRESH_GROUPS.INCIDENTS
            );

          if (
            dashboardMountedRef.current &&
            (
              refreshResult.failed.length > 0 ||
              refreshResult.cancelled.length > 0
            )
          ) {
            const presentation = presentRefreshFailure({
              successful: refreshResult.successful,
              failed: refreshResult.failed,
              cancelled: refreshResult.cancelled,
              operationSucceeded: mutationConfirmed,
            });

            const message = mutationConfirmed
              ? formatErrorMessage(presentation)
              : "Unable to confirm the current incident status. Refresh incident records before submitting another update.";

            if (message) {
              setIncidentWarning((previousWarning) =>
                previousWarning
                  ? `${previousWarning} ${message}`
                  : message
              );
            }
          }
        }
      } catch {
        if (dashboardMountedRef.current) {
          const presentation = presentRefreshFailure({
            failed: ["incidents"],
            operationSucceeded: mutationConfirmed,
          });

          const message = mutationConfirmed
            ? formatErrorMessage(presentation)
            : "Incident synchronization failed. Refresh incident records before submitting another update.";

          setIncidentWarning((previousWarning) =>
            previousWarning
              ? `${previousWarning} ${message}`
              : message
          );
        }
      } finally {
        incidentMutationLockRef.current = false;

        incidentRefreshInterruptedRef.current = false;

        if (dashboardMountedRef.current) {
          setIncidentUpdatingId(null);
        }
      }
    }
  };

  const resourceLabels = {
    health: "Backend health",
    alertStats: "Alert statistics",
    alerts: "Recent security alerts",
    incidents: "Incidents",
    mlStats: "ML statistics",
  };

  const failedResources = Object.keys(resourceFailures);

  const availableResources = DASHBOARD_RESOURCES.filter(
    (resource) =>
      data?.[resource] != null &&
      !Object.hasOwn(resourceFailures, resource)
  );

  const refreshPresentation = presentRefreshFailure({
    successful: availableResources,
    failed: failedResources,
  });

  const dashboardPresentation =
    error ??
    (refreshPresentation.silent ? null : refreshPresentation);

  const healthAvailable =
    data?.health != null &&
    !Object.hasOwn(resourceFailures, "health");

  const healthFailed =
    Object.hasOwn(resourceFailures, "health");

  const stats = data?.alertStats;
  const recentAlerts = data?.alerts?.alerts ?? EMPTY_ALERTS;
  const incidentsAvailable = Array.isArray(
    data?.incidents?.incidents
  );

  const incidentResourceFailure =
    resourceFailures.incidents ?? null;

  const incidentsStale =
    incidentsAvailable && Boolean(incidentResourceFailure);

  const incidents = incidentsAvailable
    ? data.incidents.incidents
    : [];

  const incidentCount = incidentsAvailable
    ? (data.incidents.total ?? incidents.length)
    : null;
  const mlStats = data?.mlStats;

  const selectedIncident = incidents.find(
    (incident) => incident.incident_id === selectedIncidentId
  );

  // Severity chart data
  const severityData = useMemo(() => {
    if (!stats) return [];

    return [
      {
        name: "High",
        value: stats.high ?? 0,
        color: severityColors.HIGH,
      },
      {
        name: "Medium",
        value: stats.medium ?? 0,
        color: severityColors.MEDIUM,
      },
      {
        name: "Low",
        value: stats.low ?? 0,
        color: severityColors.LOW,
      },
    ].filter((item) => item.value > 0);
  }, [stats]);

  // Activity chart data
  const activityData = useMemo(() => {
    const daily = {};

    [...recentAlerts].reverse().forEach((alert) => {
      const date = alert.created_at?.split(" ")[0];

      if (date) {
        daily[date] = (daily[date] || 0) + 1;
      }
    });

    return Object.entries(daily).map(([date, count]) => ({
      date: date.slice(5),
      alerts: count,
    }));
  }, [recentAlerts]);

  const pageDescriptions = {
    Overview: "Monitor your security environment from one place.",
    "Security Alerts": "Review, investigate and manage security alerts.",
    Incidents: "Track and manage detected security incidents.",
    "Log Analyzer": "Upload and analyze security log files.",
    "ML Detection": "Review machine-learning detection statistics.",
  };

  return (
    <div className="app-shell">
      {sidebarOpen && (
        <button
          className="mobile-overlay"
          aria-label="Close navigation"
          tabIndex={-1}
          onClick={closeSidebar}
        />
      )}

      {/* Sidebar */}
      <aside
        id="soc-navigation"
        className={`sidebar ${sidebarOpen ? "sidebar-open" : ""}`}
        aria-label="Security operations sidebar"
      >
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={23} />
          </div>

          <div>
            <h2>MINI SOC</h2>
            <span>SECURITY OPERATIONS</span>
          </div>

          <button
            className="mobile-close"
            ref={sidebarCloseRef}
            onClick={closeSidebar}
            aria-label="Close sidebar"
          >
            <X size={19} />
          </button>
        </div>

        <div className="environment">
          <span className={`status-dot ${data ? "connected" : ""}`} />
          <span>SOC WORKSPACE</span>
          
        </div>

        <nav className="navigation" aria-label="Main navigation">
          {["MAIN", "OPERATIONS"].map((group) => (
            <div className="nav-group" key={group}>
              <p className="nav-heading">{group}</p>

              {navigation
                .filter((item) =>
                  item.group === group &&
                  (
                    item.label !== "Log Analyzer" ||
                    permissions.canAnalyzeLogs
                  )
                )
                .map(({ label, icon: Icon }) => (
                  <button
                    key={label}
                    aria-current={activePage === label ? "page" : undefined}
                    className={`nav-item ${
                      activePage === label ? "active" : ""
                    }`}
                    onClick={() => {
                      if (label === "ML Detection") {
                        setMlVisited(true);
                      }

                      setActivePage(label);
                      closeSidebar();
                    }}
                  >
                    <Icon size={18} />
                    <span>{label}</span>

                    {activePage === label && (
                      <span className="active-indicator" />
                    )}
                  </button>
                ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="profile">
            <div className="avatar">
              {user?.username?.slice(0, 2).toUpperCase() || "?"}
            </div>

            <div className="profile-info">
              <strong>{user?.username || "Unknown user"}</strong>
              <span>{permissions.role || "Unknown role"}</span>
            </div>

          </div>
        </div>
      </aside>

      {/* Main area */}
      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="menu-button"
              ref={menuButtonRef}
              onClick={() => setSidebarOpen(true)}
              aria-label="Open navigation"
              aria-expanded={sidebarOpen}
              aria-controls="soc-navigation"
            >
              <Menu size={21} />
            </button>

            <div className="breadcrumb">
              <span>Workspace</span>
              <span className="breadcrumb-divider">/</span>
              <strong>{activePage}</strong>
            </div>
          </div>

          <div className="topbar-right">
            <div className="api-status" role="status" aria-live="polite">
              <span className={`status-dot ${healthAvailable ? "connected" : ""}`} />

              <span>
                {healthAvailable
                  ? "API Connected"
                  : healthFailed
                    ? "API Health Unavailable"
                    : loading
                      ? "Connecting..."
                      : "API Status Unknown"}
              </span>
            </div>

            <button
              className="icon-button"
              onClick={loadDashboard}
              aria-label="Refresh dashboard"
              title="Refresh dashboard"
              disabled={loading}
            >
              <RefreshCw
                size={17}
                className={loading ? "spin" : ""}
              />
            </button>
          </div>
        </header>

        <div className="content">
          {/* Page heading */}
          <section className="page-heading">
            <div>
              <div className="eyebrow">
                <span className="eyebrow-line" />
                SECURITY COMMAND CENTER
              </div>

              <h1>{activePage}</h1>
              <p>{pageDescriptions[activePage]}</p>
            </div>

            <div className="heading-actions">
              <button
                className="secondary-button"
                onClick={loadDashboard}
                disabled={loading}
              >
                <RefreshCw size={15} />
                Refresh
              </button>

              <button
                className="primary-button"
                onClick={() => setActivePage("Overview")}
              >
                <Activity size={16} />
                System Overview
              </button>
            </div>
          </section>

          {/* Dashboard error and partial refresh presentation */}
          {dashboardPresentation && (
            <section
              className="connection-banner error-banner"
              role={dashboardPresentation.severity === "warning"
                ? "status"
                : "alert"}
              style={
                dashboardPresentation.severity === "warning"
                  ? {
                      borderColor: "#efb65e",
                      background: "rgba(239, 182, 94, 0.08)",
                    }
                  : undefined
              }
            >
              <div className="connection-icon">
                <AlertCircle size={20} />
              </div>

              <div className="connection-copy">
                <strong>{dashboardPresentation.title}</strong>

                <span>
                  {formatErrorMessage(dashboardPresentation)}
                </span>

                {failedResources.map((resource) => (
                  <span key={resource}>
                    {resourceLabels[resource]}:{" "}
                    {resourceFailures[resource].title}
                    {data?.[resource] != null
                      ? " (showing previously loaded data)"
                      : " (data unavailable)"}
                  </span>
                ))}
              </div>

              <button
                className="secondary-button"
                onClick={loadDashboard}
                disabled={loading}
              >
                {loading ? "Refreshing..." : "Refresh"}
              </button>
            </section>
          )}

          {/* API connection */}
          {!dashboardPresentation && (healthAvailable || loading) && (
            <section className="connection-banner success-banner">
              <div className="connection-icon">
                <ShieldCheck size={20} />
              </div>

              <div className="connection-copy">
                <strong>
                  {data?.health?.service ??
                    "Connecting to security backend"}
                </strong>

                <span>
                  {healthAvailable
                    ? "Backend health check succeeded. Dashboard values are from your FastAPI backend."
                    : "Retrieving security statistics and alerts..."}
                </span>
              </div>

              <span className="connected-tag">
                {healthAvailable ? "CONNECTED" : "CONNECTING"}
              </span>
            </section>
          )}

          {/* OVERVIEW */}
          {activePage === "Overview" && (
            <>
              <section className="section-heading">
                <div>
                  <h2>Security Overview</h2>
                  <p>
                    Metrics retrieved from your security monitoring system
                  </p>
                </div>

                <span className="period-label">
                  {loading ? "Updating..." : "Backend snapshot"}
                </span>
              </section>

              <section className="metrics-grid">
                <MetricCard
                  title="Total Alerts"
                  value={stats?.total}
                  description="Recorded security alerts"
                  icon={ShieldAlert}
                  tone="blue"
                />

                <MetricCard
                  title="High Severity"
                  value={stats?.high}
                  description="High severity alerts"
                  icon={AlertCircle}
                  tone="red"
                />

                <MetricCard
                  title="Incidents"
                  value={data?.incidents?.total}
                  description="Recorded incidents"
                  icon={ClipboardList}
                  tone="orange"
                />

                <MetricCard
                  title="ML Alerts"
                  value={mlStats?.total}
                  description={`${mlStats?.unassessed ?? "—"} unassessed`}
                  icon={Activity}
                  tone="purple"
                />
              </section>

              <section className="metrics-grid status-grid">
                <MetricCard
                  title="Open Alerts"
                  value={stats?.open}
                  description="Awaiting investigation"
                  icon={AlertCircle}
                  tone="red"
                />

                <MetricCard
                  title="Acknowledged"
                  value={stats?.acknowledged}
                  description="Acknowledged alerts"
                  icon={ShieldCheck}
                  tone="blue"
                />

                <MetricCard
                  title="Resolved"
                  value={stats?.resolved}
                  description="Resolved alerts"
                  icon={ShieldCheck}
                  tone="purple"
                />

                <MetricCard
                  title="Unassessed ML"
                  value={mlStats?.unassessed}
                  description="Awaiting assessment"
                  icon={Gauge}
                  tone="orange"
                />
              </section>

              {/* LAZY-LOADED DASHBOARD CHARTS */}
              <Suspense
                fallback={
                  <section
                    className="dashboard-grid"
                    role="status"
                    aria-live="polite"
                  >
                    <div className="panel activity-panel">
                      <div className="panel-heading">
                        <div>
                          <h3>Recent Alert Activity</h3>
                          <p>Loading chart data...</p>
                        </div>

                        <span className="panel-icon">
                          <Activity size={18} />
                        </span>
                      </div>

                      <EmptyState text="Loading activity chart..." />
                    </div>

                    <div className="panel severity-panel">
                      <div className="panel-heading">
                        <div>
                          <h3>Alert Severity</h3>
                          <p>Loading severity distribution...</p>
                        </div>

                        <span className="panel-icon">
                          <Shield size={18} />
                        </span>
                      </div>

                      <EmptyState text="Loading severity chart..." />
                    </div>
                  </section>
                }
              >
                {data?.alerts != null && stats != null ? (
                  <DashboardCharts
                    activityData={activityData}
                    severityData={severityData}
                    totalAlerts={stats?.total ?? 0}
                    EmptyState={EmptyState}
                  />
                ) : (
                  <section className="dashboard-grid">
                    <div className="panel activity-panel">
                      <div className="panel-heading">
                        <div>
                          <h3>Recent Alert Activity</h3>
                          <p>Recent security alert statistics</p>
                        </div>
                      </div>

                      <EmptyState
                        text={
                          loading
                            ? "Loading chart data..."
                            : "Chart data is unavailable. Refresh the dashboard."
                        }
                      />
                    </div>

                    <div className="panel severity-panel">
                      <div className="panel-heading">
                        <div>
                          <h3>Alert Severity</h3>
                          <p>Security alert severity distribution</p>
                        </div>
                      </div>

                      <EmptyState
                        text={
                          loading
                            ? "Loading severity data..."
                            : "Chart data is unavailable. Refresh the dashboard."
                        }
                      />
                    </div>
                  </section>
                )}
              </Suspense>

              <section className="panel recent-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Recent Security Alerts</h3>
                    <p>Latest records returned by your backend</p>
                  </div>

                  <button
                    className="text-button"
                    onClick={() => setActivePage("Security Alerts")}
                  >
                    View all alerts →
                  </button>
                </div>

                {data?.alerts != null ? (
                  <AlertTable alerts={recentAlerts.slice(0, 5)} />
                ) : (
                  <EmptyState
                    text={
                      loading
                        ? "Loading recent security alerts..."
                        : "Recent security alerts are unavailable. Refresh the dashboard."
                    }
                  />
                )}
              </section>
            </>
          )}

          {/* SECURITY ALERTS */}
          {activePage === "Security Alerts" && (
            <Suspense
              fallback={
                <section
                  className="panel"
                  role="status"
                  style={{ padding: "24px" }}
                >
                  <p>Loading Security Alerts...</p>
                </section>
              }
            >
              <AlertManagement onAlertUpdated={refreshSecurityDashboard} />
            </Suspense>
          )}

          {/* INCIDENTS */}
          {activePage === "Incidents" && (
            <div className="incident-management">
              <section className="panel recent-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Incident Management</h3>
                    <p>
                      Review correlated security incidents and manage
                      their status.
                    </p>
                  </div>

                  <div className="panel-icon">
                    <ClipboardList size={19} />
                  </div>
                </div>

                <div className="incident-summary">
                  <span>
                    {incidentsStale
                      ? "Previously loaded incident count"
                      : "Total incidents"}
                  </span>
                  <strong>{incidentCount ?? "—"}</strong>
                </div>

                {incidentResourceFailure && (
                  <div
                    className="incident-message error-message"
                    role={incidentsStale ? "status" : "alert"}
                    style={
                      incidentsStale
                        ? {
                            color: "#efb65e",
                            borderColor: "rgba(239, 182, 94, 0.35)",
                            background: "rgba(239, 182, 94, 0.08)",
                          }
                        : undefined
                    }
                  >
                    <strong>
                      {incidentsStale
                        ? "Incident records may be outdated"
                        : "Incident records unavailable"}
                    </strong>

                    <p>
                      {formatErrorMessage(incidentResourceFailure)}
                    </p>

                    {incidentsStale && (
                      <p>
                        Previously loaded incident records and details
                        are displayed. Refresh before relying on
                        their current status.
                      </p>
                    )}

                    <button
                      type="button"
                      className="text-button"
                      disabled={loading || incidentUpdatingId !== null}
                      onClick={() =>
                        refreshDashboard(REFRESH_GROUPS.INCIDENTS)
                      }
                    >
                      Refresh incidents
                    </button>
                  </div>
                )}

                {incidentError && (
                  <div
                    className="incident-message error-message"
                    role="alert"
                  >
                    {incidentError}
                  </div>
                )}

                {incidentWarning && (
                  <div
                    className="incident-message"
                    role="status"
                    style={{
                      color: "#efb65e",
                      border: "1px solid rgba(239, 182, 94, 0.35)",
                      background: "rgba(239, 182, 94, 0.08)",
                    }}
                  >
                    <strong>Incident operation warning</strong>

                    <p>{incidentWarning}</p>

                    <button
                      type="button"
                      className="text-button"
                      disabled={loading || incidentUpdatingId !== null}
                      onClick={async () => {
                        const result = await refreshDashboard(
                          REFRESH_GROUPS.INCIDENTS
                        );

                        if (
                          dashboardMountedRef.current &&
                          !incidentMutationLockRef.current &&
                          result.successful.includes("incidents") &&
                          result.failed.length === 0 &&
                          result.cancelled.length === 0
                        ) {
                          setIncidentWarning((previousWarning) =>
                            previousWarning === incidentWarning
                              ? ""
                              : previousWarning
                          );
                        }
                      }}
                    >
                      Refresh incidents
                    </button>
                  </div>
                )}

                {incidentSuccess && (
                  <div
                    className="incident-message success-message"
                    role="status"
                  >
                    {incidentSuccess}
                  </div>
                )}

                {!incidentsAvailable ? (
                  <div className="empty-table">
                    {loading && !incidentResourceFailure ? (
                      <>
                        <RefreshCw size={25} />
                        <strong>Loading incident records...</strong>
                      </>
                    ) : (
                      <>
                        <strong>Incident records unavailable</strong>
                        <span>
                          Refresh to retrieve the current incident records.
                        </span>
                      </>
                    )}
                  </div>
                ) : !incidents.length ? (
                  <div className="empty-table">
                    {incidentsStale ? (
                      <>
                        <strong>
                          Current incident records could not be verified
                        </strong>
                        <span>
                          The last successful request returned no incidents.
                        </span>
                      </>
                    ) : (
                      <>
                        <ShieldCheck size={25} />
                        <strong>No incidents recorded</strong>
                        <span>
                          Incidents will appear here after log analysis.
                        </span>
                      </>
                    )}
                  </div>
                ) : (
                  <div className="table-wrap">
                    <table className="alerts-table incidents-table">
                      <thead>
                        <tr>
                          <th>INCIDENT ID</th>
                          <th>SOURCE IP</th>
                          <th>SEVERITY</th>
                          <th>STATUS</th>
                          <th>SUMMARY</th>
                          <th>ACTION</th>
                        </tr>
                      </thead>

                      <tbody>
                        {incidents.map((incident) => (
                          <tr key={incident.incident_id}>
                            <td>
                              <strong>{incident.incident_id}</strong>
                            </td>

                            <td className="ip-cell">
                              {incident.source_ip || "N/A"}
                            </td>

                            <td>
                              <span
                                className={`severity-badge ${
                                  incident.severity?.toLowerCase() || ""
                                }`}
                              >
                                {incident.severity || "UNKNOWN"}
                              </span>
                            </td>

                            <td>
                              <span
                                className={`status-badge ${
                                  incident.status?.toLowerCase() || ""
                                }`}
                              >
                                {incident.status}
                              </span>
                            </td>

                            <td className="incident-summary-cell">
                              {incident.summary || "No summary available"}
                            </td>

                            <td>
                              <button
                                className="incident-view-button"
                                onClick={() =>
                                  setSelectedIncidentId(
                                    selectedIncidentId ===
                                      incident.incident_id
                                      ? null
                                      : incident.incident_id
                                  )
                                }
                              >
                                {selectedIncidentId ===
                                incident.incident_id
                                  ? "Close"
                                  : "Details"}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              {selectedIncident && (
                <section className="panel incident-details-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Incident Details</h3>
                      <p>{selectedIncident.incident_id}</p>
                    </div>
                  </div>

                  <div className="incident-detail-grid">
                    <div>
                      <span>SOURCE IP</span>
                      <strong>
                        {selectedIncident.source_ip || "N/A"}
                      </strong>
                    </div>

                    <div>
                      <span>SEVERITY</span>
                      <strong>
                        {selectedIncident.severity || "UNKNOWN"}
                      </strong>
                    </div>

                    <div>
                      <span>CURRENT STATUS</span>
                      <strong>{selectedIncident.status}</strong>
                    </div>

                    <div>
                      <span>CORRELATED ALERTS</span>
                      <strong>
                        {selectedIncident.alerts?.length ?? 0}
                      </strong>
                    </div>
                  </div>

                  <div className="incident-description">
                    <h4>Incident Summary</h4>
                    <p>
                      {selectedIncident.summary ||
                        "No summary available."}
                    </p>
                  </div>

                  <div className="incident-description">
                    <h4>Recommended Action</h4>
                    <p>
                      {selectedIncident.recommended_action ||
                        "No recommended action available."}
                    </p>
                  </div>

                  <div className="incident-description">
                    <h4>Correlated Alerts</h4>

                    {selectedIncident.alerts?.length ? (
                      <div className="table-wrap">
                        <table className="alerts-table">
                          <thead>
                            <tr>
                              <th>DETECTION RULE</th>
                              <th>SOURCE IP</th>
                              <th>SEVERITY</th>
                              <th>ATTEMPTS</th>
                            </tr>
                          </thead>

                          <tbody>
                            {selectedIncident.alerts.map(
                              (alert, index) => (
                                <tr key={`${alert.rule}-${index}`}>
                                  <td>{alert.rule}</td>

                                  <td className="ip-cell">
                                    {alert.source_ip}
                                  </td>

                                  <td>
                                    <span
                                      className={`severity-badge ${
                                        alert.severity?.toLowerCase() ||
                                        ""
                                      }`}
                                    >
                                      {alert.severity}
                                    </span>
                                  </td>

                                  <td>{alert.attempts ?? "N/A"}</td>
                                </tr>
                              )
                            )}
                          </tbody>
                        </table>
                      </div>
                    ) : (
                      <p>No correlated alerts available.</p>
                    )}
                  </div>

                  <div className="incident-status-control">
                    <label htmlFor="incident-status">
                      {permissions.canUpdateIncidents
                        ? "Update Incident Status"
                        : "Incident Status (Read-only)"}
                    </label>

                    <select
                      id="incident-status"
                      name="incident_status"
                      value={selectedIncident.status}
                      disabled={
                        !permissions.canUpdateIncidents ||
                        incidentUpdatingId !== null ||
                        incidentsStale ||
                        !incidentsAvailable
                      }
                      onChange={(event) =>
                        permissions.canUpdateIncidents &&
                        handleIncidentStatusChange(
                          selectedIncident.incident_id,
                          event.target.value
                        )
                      }
                    >
                      <option value="OPEN">Open</option>
                      <option value="INVESTIGATING">
                        Investigating
                      </option>
                      <option value="RESOLVED">Resolved</option>
                    </select>

                    {incidentUpdatingId ===
                      selectedIncident.incident_id && (
                      <span>Updating incident...</span>
                    )}

                    {incidentsStale && (
                      <span role="status">
                        Refresh incident records before updating
                        their status.
                      </span>
                    )}
                  </div>
                </section>
              )}
            </div>
          )}

          {/* ML DETECTION */}
          {mlVisited && (
            <div
              hidden={activePage !== "ML Detection"}
              style={{
                display:
                  activePage === "ML Detection"
                    ? undefined
                    : "none",
              }}
            >
              <Suspense
                fallback={
                  <section
                    className="panel"
                    role="status"
                    style={{ padding: "24px" }}
                  >
                    <p>Loading ML Detection...</p>
                  </section>
                }
              >
                <MLDetection
                  onAnalysisComplete={refreshMlDashboard}
                />
              </Suspense>
            </div>
          )}

          {/* LOG ANALYZER */}
          {activePage === "Log Analyzer" && permissions.canAnalyzeLogs && (
            <section className="log-analyzer-layout">
              <div className="panel log-upload-panel">
                <div className="panel-heading">
                  <div>
                    <h3>Upload Security Logs</h3>
                    <p>
                      Choose a file for backend security analysis
                    </p>
                  </div>

                  <span className="panel-icon">
                    <Upload size={19} />
                  </span>
                </div>

                <form onSubmit={(event) => {
                  if (!permissions.canAnalyzeLogs) {
                    event.preventDefault();
                    return;
                  }
                  return handleLogAnalysis(event);
                }}>
                  <label
                    className="log-dropzone"
                    htmlFor="log-file"
                  >
                    <div className="log-upload-icon">
                      <Upload size={28} />
                    </div>

                    <strong>
                      {selectedLogFile
                        ? selectedLogFile.name
                        : "Choose a log file to analyze"}
                    </strong>

                    <span>
                      {selectedLogFile
                        ? `${(selectedLogFile.size / 1024).toFixed(2)} KB`
                        : "Click here to browse your computer"}
                    </span>

                    <input
                      id="log-file"
                      name="log_file"
                      type="file"
                      accept=".log,.txt,.csv,.json"
                      onChange={handleFileSelection}
                      disabled={
                        analyzing ||
                        analysisRecovering ||
                        analysisRecoveryRequired
                      }
                    />
                  </label>

                  <div className="supported-formats">
                    <span>SUPPORTED FORMATS</span>

                    <div>
                      {[".LOG", ".TXT", ".CSV", ".JSON"].map(
                        (format) => (
                          <span key={format}>{format}</span>
                        )
                      )}
                    </div>
                  </div>

                  {analysisWarning && (
                    <div
                      className="analysis-error"
                      role="status"
                      style={{
                        color: "#fbbf24",
                        borderColor: "rgba(245, 158, 11, 0.35)",
                        background: "rgba(245, 158, 11, 0.08)",
                        alignItems: "flex-start",
                      }}
                    >
                      <AlertCircle size={17} />

                      <div style={{ flex: 1 }}>
                        <strong>
                          {analysisOutcomeUnknown
                            ? "Analysis outcome uncertain"
                            : "Analysis warning"}
                        </strong>

                        <p style={{ margin: "6px 0" }}>
                          {analysisWarning}
                        </p>

                        {analysisRecoveryRequired && (
                          <button
                            type="button"
                            className="text-button"
                            disabled={
                              analyzing || analysisRecovering
                            }
                            onClick={handleLogRecovery}
                          >
                            {analysisRecovering
                              ? "Refreshing affected records..."
                              : "Refresh affected records"}
                          </button>
                        )}
                      </div>
                    </div>
                  )}

                  {analysisError && (
                    <div
                      className="analysis-error"
                      role="alert"
                    >
                      <AlertCircle size={17} />
                      <span>{analysisError}</span>
                    </div>
                  )}

                  <button
                    type="submit"
                    className="primary-button analyze-button"
                    disabled={
                      !selectedLogFile ||
                      analyzing ||
                      analysisRecovering ||
                      analysisRecoveryRequired
                    }
                  >
                    {analyzing ? (
                      <>
                        <RefreshCw
                          size={16}
                          className="spin"
                        />
                        Analyzing Log...
                      </>
                    ) : (
                      <>
                        <Activity size={16} />
                        Analyze Log File
                      </>
                    )}
                  </button>
                </form>
              </div>

              {/* Analysis response */}
              {analysisResult !== null && (
                <div className="panel analysis-results-panel">
                  <div className="panel-heading">
                    <div>
                      <h3>Analysis Results</h3>
                      <p>
                        Response received from POST /logs/analyze
                      </p>
                    </div>

                    <span className="connected-tag">
                      SUCCESS
                    </span>
                  </div>

                  <div className="analysis-success">
                    <ShieldCheck size={19} />
                    Log analysis completed successfully.
                  </div>

                  <div className="result-file-name">
                    Analyzed file:{" "}
                    <strong>{selectedLogFile?.name}</strong>
                  </div>

                  <h4>Backend Response</h4>

                  <pre className="analysis-json">
                    {typeof analysisResult === "string"
                      ? analysisResult
                      : JSON.stringify(analysisResult, null, 2)}
                  </pre>
                </div>
              )}
            </section>
          )}

          {/* Footer */}
          <footer className="footer">
            <span>AI-ASSISTED MINI SOC</span>
            <span>
              Security Monitoring Platform · Development Build
            </span>
          </footer>
        </div>
      </main>
    </div>
  );
}

// Metric card component
function MetricCard({
  title,
  value,
  description,
  icon: Icon,
  tone,
}) {
  return (
    <article className="metric-card">
      <div className="metric-top">
        <span>{title}</span>

        <div className={`metric-icon ${tone}`}>
          <Icon size={19} />
        </div>
      </div>

      <div className="metric-value">
        {value ?? "—"}
      </div>

      <div className="metric-description">
        {description}
      </div>
    </article>
  );
}

// Empty state component
function EmptyState({ text }) {
  return (
    <div className="empty-chart">
      <Activity size={25} />
      <strong>{text}</strong>
    </div>
  );
}

// Security alerts table
function AlertTable({ alerts }) {
  if (!alerts.length) {
    return (
      <div className="empty-table">
        <ShieldCheck size={25} />
        <strong>No alerts returned</strong>
      </div>
    );
  }

  return (
    <div className="table-wrap">
      <table className="alerts-table">
        <thead>
          <tr>
            <th>DETECTION RULE</th>
            <th>SOURCE IP</th>
            <th>SEVERITY</th>
            <th>ATTEMPTS</th>
            <th>STATUS</th>
            <th>CREATED</th>
          </tr>
        </thead>

        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.id}>
              <td>
                <strong>{alert.rule}</strong>
                <small>{alert.message}</small>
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
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default App;