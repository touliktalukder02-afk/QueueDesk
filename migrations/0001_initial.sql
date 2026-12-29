PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS queues (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, minutes INTEGER NOT NULL,
 accepting INTEGER NOT NULL DEFAULT 1, created INTEGER NOT NULL,
 revision INTEGER NOT NULL DEFAULT 0, password_hash TEXT NOT NULL,
 recovery_hash TEXT NOT NULL, next_number INTEGER NOT NULL DEFAULT 1,
 next_rank INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS tickets (
 id TEXT PRIMARY KEY, queue TEXT NOT NULL REFERENCES queues(id) ON DELETE CASCADE,
 number INTEGER NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL,
 created INTEGER NOT NULL, started INTEGER, ended INTEGER,
 rank INTEGER NOT NULL DEFAULT 0, phone TEXT, email TEXT,
 source TEXT NOT NULL DEFAULT 'online', contacted TEXT,
 UNIQUE(queue, number)
);
CREATE INDEX IF NOT EXISTS tickets_waiting_rank ON tickets(queue,status,rank,number);
CREATE TABLE IF NOT EXISTS organizer_sessions (
 token_hash TEXT PRIMARY KEY, queue_id TEXT NOT NULL REFERENCES queues(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS organizer_sessions_queue ON organizer_sessions(queue_id);
CREATE INDEX IF NOT EXISTS organizer_sessions_expiry ON organizer_sessions(expires_at);
CREATE TABLE IF NOT EXISTS rate_limits (
 rate_key TEXT PRIMARY KEY,window_start INTEGER NOT NULL, count INTEGER NOT NULL
);
