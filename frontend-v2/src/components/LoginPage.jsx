import { useState } from "react";

import {
  ShieldCheck,
  User,
  Lock,
  Eye,
  EyeOff,
  LogIn,
  LoaderCircle,
  AlertCircle,
} from "lucide-react";

import { useAuth } from "../useAuth.js";

import "./LoginPage.css";

export default function LoginPage() {
  const { login, status, error } = useAuth();

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] =
    useState(false);

  const busy = status === "authenticating";

  async function handleSubmit(event) {
    event.preventDefault();

    if (busy || !username.trim() || !password) {
      return;
    }

    const submittedPassword = password;

    setPassword("");
    setShowPassword(false);

    await login(
      username.trim(),
      submittedPassword
    );
  }

  return (
    <main className="soc-login-page">
      <header className="soc-login-header">
        <div className="soc-login-brand">
          <ShieldCheck size={25} />
          <span>AI-Assisted Mini SOC</span>
        </div>

        <span className="soc-login-access">
          Secure access
        </span>
      </header>

      <section
        className="soc-login-content"
        aria-labelledby="soc-login-title"
      >
        <div className="soc-login-card">
          <div className="soc-login-heading">
            <div className="soc-login-emblem">
              <ShieldCheck size={42} />
            </div>

            <h1 id="soc-login-title">
              SOC Operator Login
            </h1>

            <p>
              Sign in to your security operations center.
            </p>
          </div>

          {error && (
            <div
              className="soc-login-error"
              role="alert"
            >
              <AlertCircle size={18} />
              <span>{error}</span>
            </div>
          )}

          <form
            className="soc-login-form"
            onSubmit={handleSubmit}
            aria-busy={busy}
          >
            <div className="soc-login-field">
              <label htmlFor="soc-username">
                Username
              </label>

              <div className="soc-login-input">
                <User size={19} />

                <input
                  id="soc-username"
                  name="username"
                  type="text"
                  autoComplete="username"
                  autoCapitalize="none"
                  spellCheck={false}
                  placeholder="Enter your username"
                  value={username}
                  onChange={(event) =>
                    setUsername(event.target.value)
                  }
                  minLength={3}
                  maxLength={64}
                  required
                  disabled={busy}
                />
              </div>
            </div>

            <div className="soc-login-field">
              <label htmlFor="soc-password">
                Password
              </label>

              <div className="soc-login-input">
                <Lock size={19} />

                <input
                  id="soc-password"
                  name="password"
                  type={
                    showPassword
                      ? "text"
                      : "password"
                  }
                  autoComplete="current-password"
                  placeholder="Enter your password"
                  value={password}
                  onChange={(event) =>
                    setPassword(event.target.value)
                  }
                  maxLength={128}
                  required
                  disabled={busy}
                />

                <button
                  className="soc-password-toggle"
                  type="button"
                  aria-label={
                    showPassword
                      ? "Hide password"
                      : "Show password"
                  }
                  aria-pressed={showPassword}
                  disabled={busy}
                  onClick={() =>
                    setShowPassword(
                      (previous) => !previous
                    )
                  }
                >
                  {showPassword
                    ? <EyeOff size={19} />
                    : <Eye size={19} />}
                </button>
              </div>
            </div>

            <button
              className="soc-login-submit"
              type="submit"
              disabled={
                busy ||
                !username.trim() ||
                !password
              }
            >
              {busy ? (
                <LoaderCircle
                  size={20}
                  className="soc-auth-spinner"
                />
              ) : (
                <LogIn size={20} />
              )}

              {busy
                ? "Signing in..."
                : "Sign in securely"}
            </button>
          </form>

          <div className="soc-login-notice">
            <Lock size={14} />
            Authorized personnel only
          </div>
        </div>
      </section>

      <footer className="soc-login-footer">
        AI-Assisted Mini SOC
        <span>Security Operations Platform</span>
      </footer>
    </main>
  );
}
