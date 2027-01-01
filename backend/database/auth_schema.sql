
-- ==========================================
-- AUTHENTICATION USERS
-- ==========================================

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    username TEXT NOT NULL COLLATE NOCASE UNIQUE,

    password_hash TEXT NOT NULL,

    role TEXT NOT NULL DEFAULT 'VIEWER',

    is_active INTEGER NOT NULL DEFAULT 1,

    created_at INTEGER NOT NULL,

    updated_at INTEGER NOT NULL,

    CHECK (
        length(username) BETWEEN 3 AND 64
    ),

    CHECK (
        username NOT GLOB '*[^a-zA-Z0-9_.-]*'
    ),

    CHECK (
        length(password_hash) BETWEEN 1 AND 1024
    ),

    CHECK (
        role IN ('ADMIN', 'ANALYST', 'VIEWER')
    ),

    CHECK (
        is_active IN (0, 1)
    ),

    CHECK (
        typeof(created_at) = 'integer'
        AND created_at >= 0
    ),

    CHECK (
        typeof(updated_at) = 'integer'
        AND updated_at >= created_at
    )
);

CREATE INDEX IF NOT EXISTS idx_users_role
ON users(role);


-- ==========================================
-- AUTHENTICATION SESSIONS
-- ==========================================

CREATE TABLE IF NOT EXISTS auth_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,

    user_id INTEGER NOT NULL,

    token_hash TEXT NOT NULL UNIQUE,

    csrf_token_hash TEXT NOT NULL,

    created_at INTEGER NOT NULL,

    last_seen_at INTEGER NOT NULL,

    expires_at INTEGER NOT NULL,

    revoked_at INTEGER DEFAULT NULL,

    FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE,

    CHECK (
        length(token_hash) = 64
        AND token_hash NOT GLOB '*[^0-9a-f]*'
    ),

    CHECK (
        length(csrf_token_hash) = 64
        AND csrf_token_hash NOT GLOB '*[^0-9a-f]*'
    ),

    CHECK (
        typeof(created_at) = 'integer'
        AND created_at >= 0
    ),

    CHECK (
        typeof(last_seen_at) = 'integer'
        AND last_seen_at >= created_at
        AND last_seen_at < expires_at
    ),

    CHECK (
        typeof(expires_at) = 'integer'
        AND expires_at > created_at
    ),

    CHECK (
        revoked_at IS NULL
        OR (
            typeof(revoked_at) = 'integer'
            AND revoked_at >= created_at
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_id
ON auth_sessions(user_id);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires_at
ON auth_sessions(expires_at);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_user_revoked
ON auth_sessions(user_id, revoked_at);
