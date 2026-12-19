package server

import (
	"context"
	"database/sql"
)

// Global logical budget. SQLite reuses freed pages; WAL and indexes are separate.
const eventBudgetBytes int64 = 10 << 30

// Keep the counter transactionally consistent, including manual deletes and
// machine cascades. Only the first installation scans pre-existing payloads.
func installEventBudget(tx *sql.Tx) error {
	_, err := tx.Exec(`
 CREATE TABLE IF NOT EXISTS event_usage (id INTEGER PRIMARY KEY CHECK(id=1), bytes INTEGER NOT NULL);
 INSERT INTO event_usage(id,bytes)
 SELECT 1,(SELECT COALESCE(SUM(length(CAST(data AS BLOB))),0) FROM events)
 WHERE NOT EXISTS(SELECT 1 FROM event_usage WHERE id=1);
 CREATE TRIGGER IF NOT EXISTS events_usage_insert AFTER INSERT ON events BEGIN
 UPDATE event_usage SET bytes=bytes+length(CAST(NEW.data AS BLOB)) WHERE id=1;
 END;
 CREATE TRIGGER IF NOT EXISTS events_usage_delete AFTER DELETE ON events BEGIN
 UPDATE event_usage SET bytes=bytes-length(CAST(OLD.data AS BLOB)) WHERE id=1;
 END;
 CREATE TRIGGER IF NOT EXISTS events_usage_update AFTER UPDATE OF data ON events BEGIN
 UPDATE event_usage SET bytes=bytes+length(CAST(NEW.data AS BLOB))-length(CAST(OLD.data AS BLOB)) WHERE id=1;
 END;`)
	return err
}

func (s *Store) pruneEventBudget(ctx context.Context, limit int64) (int64, error) {
	var used int64
	if err := s.DB.QueryRowContext(ctx, "SELECT bytes FROM event_usage WHERE id=1").Scan(&used); err != nil || used <= limit {
		return 0, err
	}
	// Recheck the excess inside the delete statement. Keep the boundary row
	// when earlier rows already free enough space.
	res, err := s.DB.ExecContext(ctx, `WITH oldest AS (
 SELECT id,length(CAST(data AS BLOB)) AS size FROM events ORDER BY id LIMIT 1000
 ), candidates AS (
 SELECT id,SUM(size) OVER (ORDER BY id)-size AS preceding_bytes FROM oldest
 )
 DELETE FROM events WHERE id IN (SELECT id FROM candidates WHERE preceding_bytes < (SELECT bytes FROM event_usage WHERE id=1)-?)`, limit)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
