import {
  ShieldCheck,
  LoaderCircle,
  AlertTriangle,
  RefreshCw,
  LogOut,
  UserRound,
} from "lucide-react";

import App from "./App.jsx";
import AuthProvider from "./AuthProvider.jsx";
import { useAuth } from "./useAuth.js";
import LoginPage from "./components/LoginPage.jsx";

import "./AuthRoot.css";

function AuthStatusScreen({
  title,
  message,
  loading = false,
  onRetry,
}) {
  return (
    <main className="soc-auth-status-screen">
      <section
        className="soc-auth-status-card"
        role="status"
        aria-live="polite"
      >
        {loading ? (
          <LoaderCircle
            size={40}
            className="soc-auth-spinner"
          />
        ) : (
          <AlertTriangle size={40} />
        )}

        <h1>{title}</h1>
        <p>{message}</p>

        {onRetry && (
          <button
            type="button"
            onClick={onRetry}
          >
            <RefreshCw size={17} />
            Verify session
          </button>
        )}
      </section>
    </main>
  );
}

function AuthenticatedDashboard() {
  const { user, logout } = useAuth();

  return (
    <div className="soc-authenticated-shell">
      <header className="soc-session-bar">
        <div className="soc-session-identity">
          <ShieldCheck
            size={18}
            className="soc-session-shield"
          />

          <span className="soc-session-label">
            Authenticated session
          </span>

          <div className="soc-session-user">
            <UserRound size={15} />
            <span>{user.username}</span>
          </div>

          <span className="soc-session-role">
            {user.role}
            {user.role === "VIEWER" ? " - Read-only" : ""}
          </span>
        </div>

        <button
          type="button"
          className="soc-session-logout"
          onClick={() => void logout()}
        >
          <LogOut size={16} />
          Sign out
        </button>
      </header>

      <App key={`${user.user_id}:${user.role}`} />
    </div>
  );
}

function AuthGate() {
  const {
    status,
    error,
    isAuthenticated,
    user,
    restoreSession,
  } = useAuth();

  if (status === "checking") {
    return (
      <AuthStatusScreen
        title="Verifying session"
        message="Checking your security credentials..."
        loading
      />
    );
  }

  if (status === "logging_out") {
    return (
      <AuthStatusScreen
        title="Signing out"
        message="Closing your authenticated session..."
        loading
      />
    );
  }

  if (status === "unavailable") {
    return (
      <AuthStatusScreen
        title="Session verification required"
        message={
          error ||
          "Authentication is temporarily unavailable."
        }
        onRetry={() => void restoreSession()}
      />
    );
  }

  if (isAuthenticated && user) {
    return <AuthenticatedDashboard />;
  }

  return <LoginPage />;
}

export default function AuthRoot() {
  return (
    <AuthProvider>
      <AuthGate />
    </AuthProvider>
  );
}
