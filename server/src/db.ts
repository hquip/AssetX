// PostgreSQL production driver. The old SQLite implementation is retained as
// src/db-sqlite.ts only for rollback and offline fixtures.
export { db, databaseReadOnly } from './db-pg';
export type { Row } from './db-pg';
