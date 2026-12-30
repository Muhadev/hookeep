// Package postgrestest runs the README's example for saving events against a
// real Postgres.
package postgrestest

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/muhadev/hookeep"
)

var db *sql.DB

func saveEvent(ctx context.Context, event hookeep.Event) error {
	_, err := db.ExecContext(ctx, `
		INSERT INTO webhook_events (source, event_key, type, payload)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (source, event_key) DO NOTHING`,
		event.Source, event.Key, event.Type, event.Payload)
	return err
}

func TestReadmeHasThisExample(t *testing.T) {
	this, err := os.ReadFile("save_test.go")
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, example, _ := bytes.Cut(this, []byte("var db *sql.DB\n\n"))
	example, _, _ = bytes.Cut(example, []byte("\n}\n"))
	if len(example) == 0 || !bytes.Contains(readme, example) {
		t.Error("the README's saveEvent differs from the one tested here")
	}
}

func setup(t *testing.T) *hookeep.Keeper {
	t.Helper()
	url := os.Getenv("HOOKEEP_TEST_POSTGRES")
	if url == "" {
		t.Skip("HOOKEEP_TEST_POSTGRES is not set")
	}
	var err error
	if db, err = sql.Open("pgx", url); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(20)
	if _, err := db.Exec(`
		CREATE TABLE webhook_events (
			source    text  NOT NULL,
			event_key text  NOT NULL,
			type      text  NOT NULL,
			payload   bytea NOT NULL,
			UNIQUE (source, event_key)
		)`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = db.Exec(`DROP TABLE webhook_events`) })
	keeper, err := hookeep.New(hookeep.Config{MaxConcurrent: 200})
	if err != nil {
		t.Fatal(err)
	}
	return keeper
}

func newSource(t *testing.T, keeper *hookeep.Keeper, name string) *hookeep.Source {
	t.Helper()
	source, err := keeper.Source(hookeep.SourceConfig{
		Name:     name,
		Verifier: hookeep.SharedSecret{Header: "X-Secret", Secrets: hookeep.NewSecrets("s3cret")},
		Type:     hookeep.FromJSON("type"),
		Key:      hookeep.FromJSON("id"),
	})
	if err != nil {
		t.Fatal(err)
	}
	source.Handle("paid", saveEvent)
	return source
}

func send(h http.Handler, body string) int {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.Header.Set("X-Secret", "s3cret")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code
}

func count(t *testing.T) (n int) {
	t.Helper()
	if err := db.QueryRow(`SELECT count(*) FROM webhook_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCopiesAreSavedOnce(t *testing.T) {
	keeper := setup(t)
	stripe, paystack := newSource(t, keeper, "stripe"), newSource(t, keeper, "paystack")

	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if code := send(stripe, `{"type":"paid","id":"1"}`); code != http.StatusOK {
				t.Errorf("status = %d, want 200", code)
			}
		})
	}
	wg.Wait()
	if n := count(t); n != 1 {
		t.Errorf("100 copies of one event were saved %d times", n)
	}

	send(paystack, `{"type":"paid","id":"1"}`)
	if n := count(t); n != 2 {
		t.Errorf("the same key from another source: %d events saved, want 2", n)
	}
	for i := range 50 {
		send(stripe, fmt.Sprintf(`{"type":"paid","id":"other_%d"}`, i))
	}
	if n := count(t); n != 52 {
		t.Errorf("%d events saved, want 52", n)
	}
}

func TestFailedSaveIsResent(t *testing.T) {
	source := newSource(t, setup(t), "stripe")
	if _, err := db.Exec(`ALTER TABLE webhook_events RENAME TO moved`); err != nil {
		t.Fatal(err)
	}
	if code := send(source, `{"type":"paid","id":"1"}`); code != http.StatusInternalServerError {
		t.Errorf("status while saving fails = %d, want 500", code)
	}
	if _, err := db.Exec(`ALTER TABLE moved RENAME TO webhook_events`); err != nil {
		t.Fatal(err)
	}
	if code := send(source, `{"type":"paid","id":"1"}`); code != http.StatusOK {
		t.Errorf("status when resent = %d, want 200", code)
	}
	if n := count(t); n != 1 {
		t.Errorf("%d events saved, want 1", n)
	}
}
