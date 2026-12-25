-- V3: key-value meta store (onboarding flag, misc singletons).
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
