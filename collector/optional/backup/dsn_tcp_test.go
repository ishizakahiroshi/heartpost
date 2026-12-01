package backup

import (
	"strings"
	"testing"
)

func TestMysqlBaseArgsKeepsTCPDestination(t *testing.T) {
	for _, tc := range []struct {
		dsn  string
		want string
	}{
		{"example:synthetic@tcp(db.example.test:3307)/app", "-h db.example.test -P 3307 --protocol=TCP"},
		{"example:synthetic@tcp(db.example.test)/app", "-h db.example.test -P 3306 --protocol=TCP"},
		{"example:synthetic@tcp([2001:db8::5]:3308)/app", "-h 2001:db8::5 -P 3308 --protocol=TCP"},
		{"example:synthetic@tcp([2001:db8::5])/app", "-h 2001:db8::5 -P 3306 --protocol=TCP"},
		{"example:synthetic@tcp()/app", "-h 127.0.0.1 -P 3306 --protocol=TCP"},
	} {
		user, pass, args := mysqlBaseArgs(tc.dsn)
		joined := strings.Join(args, " ")
		if user != "example" || pass != "synthetic" || !strings.Contains(joined, tc.want) {
			t.Errorf("mysqlBaseArgs(%q) = %q, %q, %q; want args containing %q", tc.dsn, user, pass, joined, tc.want)
		}
	}
}

func TestMysqlBaseArgsUnixSocketUnchanged(t *testing.T) {
	_, _, args := mysqlBaseArgs("example:synthetic@unix(/tmp/example.sock)/app")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-S /tmp/example.sock") || strings.Contains(joined, "-h ") || strings.Contains(joined, "--protocol") {
		t.Fatalf("unix DSN args = %q", joined)
	}
}
