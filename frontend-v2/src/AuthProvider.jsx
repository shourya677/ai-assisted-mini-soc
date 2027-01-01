import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";

import { api } from "./api.js";
import { AuthContext } from "./authContext.js";

import {
  sessionLifecycle,
} from "./sessionLifecycle.js";

import {
  readCsrfToken,
} from "./authCredentials.js";

const INITIAL_STATE = {
  status: "checking",
  user: null,
  error: null,
};

function createState(
  status,
  user = null,
  error = null
) {
  return {
    status,
    user,
    error,
  };
}

function getAuthError(error, action) {
  if (action === "login" && error?.status === 401) {
    return "Invalid username or password.";
  }

  if (error?.status === 429) {
    return "Too many requests. Please try again later.";
  }

  if (error?.status === 403) {
    return "Session security verification failed.";
  }

  if (error?.status === 422) {
    return "Please check your username and password.";
  }

  return "Authentication could not be verified. Please try again.";
}

export default function AuthProvider({ children }) {
  const [state, setState] = useState(INITIAL_STATE);

  const mountedRef = useRef(false);
  const operationRef = useRef(0);
  const busyRef = useRef(false);
  const controllerRef = useRef(null);
  const identityCredentialRef = useRef(null);

  const beginOperation = useCallback(() => {
    if (busyRef.current) {
      return null;
    }

    busyRef.current = true;

    controllerRef.current?.abort();

    const controller = new AbortController();

    controllerRef.current = controller;

    operationRef.current += 1;

    return {
      id: operationRef.current,
      controller,
    };
  }, []);

  const isCurrent = useCallback((operation) => {
    return (
      mountedRef.current &&
      operationRef.current === operation.id &&
      !operation.controller.signal.aborted
    );
  }, []);

  const finishOperation = useCallback((operation) => {
    if (operationRef.current === operation.id) {
      busyRef.current = false;
      controllerRef.current = null;
    }
  }, []);

  const acceptIdentity = useCallback((user) => {
    const credential = readCsrfToken();

    if (!credential) {
      identityCredentialRef.current = null;

      setState(
        createState(
          "unavailable",
          null,
          "Session security credentials are unavailable."
        )
      );

      return false;
    }

    identityCredentialRef.current = credential;

    setState(
      createState("authenticated", user)
    );

    return true;
  }, []);

  const restoreSession = useCallback(async () => {
    const operation = beginOperation();

    if (!operation) {
      return false;
    }

    const credentialBefore = readCsrfToken();

    identityCredentialRef.current = null;

    setState(createState("checking"));

    try {
      const user = await api.currentUser({
        signal: operation.controller.signal,
      });

      if (!isCurrent(operation)) {
        return false;
      }

      if (credentialBefore !== readCsrfToken()) {
        sessionLifecycle.invalidate(
          "restore_credential_changed"
        );

        setState(
          createState(
            "unavailable",
            null,
            "Session changed. Please verify your session again."
          )
        );

        return false;
      }

      return acceptIdentity(user);

    } catch (error) {
      if (!isCurrent(operation)) {
        return false;
      }

      if (error?.status === 401) {
        sessionLifecycle.invalidate(
          "restore_unauthenticated"
        );

        setState(
          createState("unauthenticated")
        );
      } else {
        setState(
          createState(
            "unavailable",
            null,
            getAuthError(error, "restore")
          )
        );
      }

      return false;

    } finally {
      finishOperation(operation);
    }
  }, [
    beginOperation,
    isCurrent,
    finishOperation,
    acceptIdentity,
  ]);

  const login = useCallback(async (
    username,
    password
  ) => {
    const operation = beginOperation();

    if (!operation) {
      return false;
    }

    identityCredentialRef.current = null;

    setState(
      createState("authenticating")
    );

    try {
      const user = await api.login(
        username,
        password,
        {
          signal: operation.controller.signal,
        }
      );

      if (!isCurrent(operation)) {
        return false;
      }

      return acceptIdentity(user);

    } catch (error) {
      if (!isCurrent(operation)) {
        return false;
      }

      const knownRejection =
        error?.status === 401 ||
        error?.status === 403 ||
        error?.status === 422 ||
        error?.status === 429;

      setState(
        createState(
          knownRejection
            ? "unauthenticated"
            : "unavailable",
          null,
          getAuthError(error, "login")
        )
      );

      return false;

    } finally {
      finishOperation(operation);
    }
  }, [
    beginOperation,
    isCurrent,
    finishOperation,
    acceptIdentity,
  ]);

  const logout = useCallback(async () => {
    const operation = beginOperation();

    if (!operation) {
      return false;
    }

    identityCredentialRef.current = null;

    setState(
      createState("logging_out")
    );

    try {
      await api.logout({
        signal: operation.controller.signal,
      });

      if (!isCurrent(operation)) {
        return false;
      }

      setState(
        createState("unauthenticated")
      );

      return true;

    } catch (error) {
      if (!isCurrent(operation)) {
        return false;
      }

      if (error?.status === 401) {
        sessionLifecycle.invalidate(
          "logout_unauthenticated"
        );

        setState(
          createState("unauthenticated")
        );

        return true;
      }

      setState(
        createState(
          "unavailable",
          null,
          "Logout could not be confirmed. Verify your session before continuing."
        )
      );

      return false;

    } finally {
      finishOperation(operation);
    }
  }, [
    beginOperation,
    isCurrent,
    finishOperation,
  ]);

  useEffect(() => {
    mountedRef.current = true;

    const unsubscribe = sessionLifecycle.subscribe(
      ({ reason }) => {
        if (
          reason !== "session_expired" &&
          reason !== "credential_changed"
        ) {
          return;
        }

        operationRef.current += 1;

        controllerRef.current?.abort();

        controllerRef.current = null;
        busyRef.current = false;

        identityCredentialRef.current = null;

        setState(
          reason === "session_expired"
            ? createState(
                "unauthenticated",
                null,
                "Your session has expired. Please sign in again."
              )
            : createState(
                "unavailable",
                null,
                "Your session has changed. Please verify it again."
              )
        );
      }
    );

    // Defer restoration so the first StrictMode
    // effect cleanup can cancel its scheduled work.
    let cancelled = false;

    queueMicrotask(() => {
      if (!cancelled && mountedRef.current) {
        void restoreSession();
      }
    });

    return () => {
      cancelled = true;
      mountedRef.current = false;

      operationRef.current += 1;

      controllerRef.current?.abort();

      controllerRef.current = null;
      busyRef.current = false;

      unsubscribe();
    };
  }, [restoreSession]);

  useEffect(() => {
    function verifyCredential() {
      if (
        identityCredentialRef.current !== null &&
        identityCredentialRef.current !== readCsrfToken()
      ) {
        sessionLifecycle.invalidate(
          "credential_changed"
        );
      }
    }

    window.addEventListener(
      "focus",
      verifyCredential
    );

    document.addEventListener(
      "visibilitychange",
      verifyCredential
    );

    return () => {
      window.removeEventListener(
        "focus",
        verifyCredential
      );

      document.removeEventListener(
        "visibilitychange",
        verifyCredential
      );
    };
  }, []);

  const contextValue = useMemo(() => ({
    ...state,
    isAuthenticated:
      state.status === "authenticated",
    login,
    logout,
    restoreSession,
  }), [
    state,
    login,
    logout,
    restoreSession,
  ]);

  return (
    <AuthContext.Provider value={contextValue}>
      {children}
    </AuthContext.Provider>
  );
}
