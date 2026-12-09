package chsink

import (
	"context"
	"strings"
	"testing"
)

// The table name is written into the INSERT statement as it stands, so the
// alert lane must refuse anything but a plain name, as the events lane and
// the retro-hunt do. The DSN here cannot be parsed, so nothing is dialed: a
// table check that runs first is the only way to get its error.
func TestOpenRefusesATableNameThatIsNotAnIdentifier(t *testing.T) {
	for _, table := range []string{
		"alerts (partition) SELECT 1 --",
		"alerts; DROP TABLE signalman.alerts",
		"`alerts`",
		"",
	} {
		_, err := Open(context.Background(), "clickhouse://localhost:notaport/signalman", table)
		if err == nil || !strings.Contains(err.Error(), "table name") {
			t.Errorf("Open with table %q: %v, want the table name refused", table, err)
		}
	}
	if q := insertQuery("signalman.alerts"); !strings.HasPrefix(q, "INSERT INTO signalman.alerts (") {
		t.Errorf("insertQuery = %q", q)
	}
}
