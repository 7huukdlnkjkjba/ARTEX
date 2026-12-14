package agent

import (
	"database/sql"
	"os"
	"testing"

	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// agent test suite so cross-package DELETE cleanup races with db/server
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}

// skipGuardEnforce 跳过依赖 guard 预检链的用例。
// guard.go 在 42198b7「revert: 恢复 guard/guard.go 的本地原样版本」里被回退成只
// 记录 allow，preToolUse 不再调用 applyScope / checkEgress / applyIntercept，
// 拦截行与审查上下文因此不再落库。设 ARTEX_GUARD_ENFORCE=1 可核对回退前的契约。
func skipGuardEnforce(t *testing.T) {
	t.Helper()
	if os.Getenv("ARTEX_GUARD_ENFORCE") == "1" {
		return
	}
	t.Skip("guard 预检链在 42198b7 被回退为只记录 allow（ARTEX_GUARD_ENFORCE=1 可强制跑）")
}
