package state

import (
	"context"
	"database/sql"
	"testing"
)

func preflightHistoricalState(t *testing.T, version int, labels, routing bool) *sql.DB {
	t.Helper()
	db := historicalStateFixture(t, version, labels, routing)
	seedUpgradeRows(t, db, labels)
	return db
}

func TestPreflightMigrationProvesKnownHistoricalLineages(t *testing.T) {
	for _, fixture := range []struct {
		name            string
		version         int
		labels, routing bool
	}{
		{"schema9", 9, false, false},
		{"production10", 10, true, false},
		{"upstream10", 10, false, false},
		{"repaired10", 10, true, false},
		{"fork-labels-11", 11, true, false},
		{"fork-repaired-11", 11, true, true},
		{"fork-legacy-12", 12, false, false},
		{"current11", 11, false, true},
		{"current12", 12, false, true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			db := preflightHistoricalState(t, fixture.version, fixture.labels, fixture.routing)
			if fixture.name == "repaired10" {
				ddl, _ := migrationsFS.ReadFile(stateMigrationsPath + "/000010_subscription_chain_proxy.up.sql")
				if _, err := db.Exec(string(ddl)); err != nil {
					t.Fatal(err)
				}
			}
			if fixture.name == "upstream10" || fixture.name == "repaired10" || fixture.routing {
				if _, err := db.Exec(`UPDATE subscriptions SET chain_relay=1`); err != nil {
					t.Fatal(err)
				}
			}
			if fixture.routing {
				if _, err := db.Exec("UPDATE subscriptions SET default_routing_disabled=1"); err != nil {
					t.Fatal(err)
				}
			}
			proof, err := MigrateStateDBForPreflight(context.Background(), db)
			if err != nil {
				t.Fatal(err)
			}
			if proof.FromVersion != fixture.version || proof.ToVersion != stateLatestVersion || len(proof.BusinessDigest) != 64 {
				t.Fatalf("missing migration bindings: %+v", proof)
			}
			assertUpgradeRows(t, db)
			var disabled bool
			if err := db.QueryRow("SELECT default_routing_disabled FROM subscriptions WHERE id='s'").Scan(&disabled); err != nil || disabled != fixture.routing {
				t.Fatalf("routing default or existing setting lost: %v", err)
			}
			if fixture.name == "upstream10" || fixture.name == "repaired10" || fixture.routing {
				var relay int
				if err := db.QueryRow(`SELECT chain_relay FROM subscriptions WHERE id='s'`).Scan(&relay); err != nil || relay != 1 {
					t.Fatal("existing chain setting lost")
				}
			}
			if again, err := MigrateStateDBForPreflight(context.Background(), db); err != nil || again.Lineage != "current-12" {
				t.Fatalf("current reentry: %v", err)
			}
		})
	}
}

func TestPreflightMigrationRejectsUnknownSourceBeforeWriting(t *testing.T) {
	for _, statement := range []string{
		`UPDATE schema_migrations SET dirty=1`,
		`UPDATE schema_migrations SET version=8`,
		`INSERT INTO schema_migrations VALUES (9,0)`,
		`ALTER TABLE subscriptions ADD COLUMN chain_proxy INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE platforms ADD COLUMN unknown TEXT`,
		`CREATE INDEX unknown_idx ON platforms(name)`,
		`CREATE TRIGGER unknown_trigger AFTER UPDATE ON platforms BEGIN DELETE FROM account_header_rules; END`,
		`CREATE VIEW unknown_view AS SELECT name FROM platforms`,
		`CREATE TABLE sqliteXpayload (value TEXT)`,
		`CREATE VIEW sqliteXview AS SELECT name FROM platforms`,
		`CREATE INDEX sqliteXindex ON platforms(name)`,
		`CREATE TRIGGER sqliteXtrigger AFTER UPDATE ON platforms BEGIN DELETE FROM account_header_rules; END`,
		`ALTER TABLE lease_display_names ADD COLUMN unknown TEXT`,
		`DROP TABLE lease_display_names`,
		`PRAGMA writable_schema=ON; UPDATE sqlite_master SET sql=replace(sql,'DEFAULT ''[]''','DEFAULT ''[ ]''') WHERE name='platforms'; PRAGMA writable_schema=OFF`,
	} {
		t.Run(statement, func(t *testing.T) {
			db := preflightHistoricalState(t, 10, true, false)
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
			before, err := preflightSchemaDigest(context.Background(), db)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := MigrateStateDBForPreflight(context.Background(), db); err == nil {
				t.Fatal("unreviewed source certified")
			}
			after, err := preflightSchemaDigest(context.Background(), db)
			if err != nil || after != before {
				t.Fatal("refused source schema modified")
			}
		})
	}
}

func TestPreflightMigrationRejectsAnyUnapprovedTransition(t *testing.T) {
	for _, statement := range []string{
		`UPDATE platforms SET updated_at_ns=updated_at_ns+1`,
		`DELETE FROM subscriptions`,
		`INSERT INTO account_header_rules VALUES ('extra','[]',99)`,
		"UPDATE subscriptions SET default_routing_disabled=1",
		`UPDATE subscriptions SET chain_proxy=1`,
		`CREATE INDEX unexpected_idx ON platforms(name)`,
		`UPDATE schema_migrations SET dirty=1`,
		`PRAGMA writable_schema=ON; UPDATE sqlite_master SET sql=replace(sql,'chain_proxy INTEGER NOT NULL DEFAULT 0','chain_proxy INTEGER NOT NULL DEFAULT 1') WHERE name='subscriptions'; PRAGMA writable_schema=OFF`,
	} {
		t.Run(statement, func(t *testing.T) {
			db := preflightHistoricalState(t, 10, true, false)
			before, err := inspectPreflightState(context.Background(), db)
			if err != nil {
				t.Fatal(err)
			}
			if err := MigrateStateDB(db); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
			if err := verifyPreflightStateMigration(context.Background(), db, before); err == nil {
				t.Fatal("unapproved migration change certified")
			}
		})
	}
	// Reintroducing the obsolete table also violates the final schema.
	db := preflightHistoricalState(t, 11, true, false)
	before, err := inspectPreflightState(context.Background(), db)
	if err != nil {
		t.Fatal(err)
	}
	if err := MigrateStateDB(db); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE lease_display_names(account TEXT)"); err != nil {
		t.Fatal(err)
	}
	if err := verifyPreflightStateMigration(context.Background(), db, before); err == nil {
		t.Fatal("obsolete table accepted")
	}
}

func TestForkStateMigrationRefusesUnknownRoutingLineage(t *testing.T) {
	for _, version := range []int{11, 12} {
		db := preflightHistoricalState(t, version, true, false)
		if version == 11 {
			if _, err := db.Exec("ALTER TABLE lease_display_names ADD COLUMN unexpected TEXT"); err != nil {
				t.Fatal(err)
			}
		}
		if err := MigrateStateDB(db); err == nil {
			t.Fatal("unknown lineage accepted")
		}
		if exists, err := hasTableColumn(db, "subscriptions", "default_routing_disabled"); err != nil || exists {
			t.Fatal("refused source modified")
		}
	}
}
