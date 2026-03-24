import Database from 'better-sqlite3';
import path from 'path';
import { SCHEMA_SQL } from './schema.js';
import { logger } from '../utils/logger.js';

let dbInstance: Database.Database | null = null;

export function initDatabase(dbPath?: string): Database.Database {
  const resolvedPath = dbPath ?? path.join(process.cwd(), 'sentinelx.db');
  logger.info(`Initialising database at ${resolvedPath}`);

  const db = new Database(resolvedPath);

  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(SCHEMA_SQL);

  dbInstance = db;
  logger.info('Database initialised successfully');
  return db;
}

export function getDb(): Database.Database {
  if (!dbInstance) {
    dbInstance = initDatabase();
  }
  return dbInstance;
}
