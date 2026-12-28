package adapters

import (
	"errors"
	"fmt"
	"testing"

	"github.com/go-sql-driver/mysql"
)

func TestRetryDeadlock(t *testing.T) {
	deadlock := fmt.Errorf("save: %w", &mysql.MySQLError{Number: 1213})
	other := errors.New("no connection")
	for name, tc := range map[string]struct {
		results []error
		want    error
		calls   int
	}{
		"ok at once":              {[]error{nil}, nil, 1},
		"ok after a deadlock":     {[]error{deadlock, nil}, nil, 2},
		"always a deadlock":       {[]error{deadlock, deadlock, deadlock}, deadlock, 3},
		"other errors come first": {[]error{other}, other, 1},
	} {
		calls := 0
		err := retryDeadlock(func() error { calls++; return tc.results[calls-1] })
		if err != tc.want || calls != tc.calls {
			t.Errorf("%s: got %v after %d calls", name, err, calls)
		}
	}
}
