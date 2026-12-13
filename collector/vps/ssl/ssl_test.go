package ssl

import "testing"

const activeTimer = "certbot.timer - Run certbot twice daily\n     Active: active (waiting) since Mon 2026-04-20 00:00:00 JST\n"

func newResult() *Result {
	return &Result{LeStatus: "不明", LeStatusClass: "warning"}
}

// A renewal failure in the log must show even while the renew timer is active
// (the normal state on a host whose renewal is set up).
func TestRenewalFailureShowsWhileTimerActive(t *testing.T) {
	log := "2026-04-20 00:00:01,000:DEBUG:certbot._internal.renewal:Failed to renew certificate example.net with error: Some challenges have failed.\n" +
		"2026-04-20 00:00:01,100:ERROR:certbot._internal.renewal:All renewals failed. The following certificates could not be renewed:\n"
	res := newResult()
	applyRenewalStatus(res, activeTimer, log)
	if res.LeStatusClass != "danger" || res.LeStatus != "失敗" {
		t.Fatalf("status = %q/%q, want 失敗/danger", res.LeStatus, res.LeStatusClass)
	}
}

// When a success line comes before a failure line, the later failure wins.
func TestRenewalLastFailureWinsOverEarlierSuccess(t *testing.T) {
	log := "2026-04-19 00:00:01,000:INFO:certbot._internal.renewal:Congratulations, all renewals succeeded\n" +
		"2026-04-20 00:00:01,000:ERROR:certbot._internal.renewal:Failed to renew certificate example.net with error: timeout\n"
	res := newResult()
	applyRenewalStatus(res, "", log)
	if res.LeStatusClass != "danger" {
		t.Fatalf("status = %q/%q, want danger", res.LeStatus, res.LeStatusClass)
	}
}

// When a later run succeeded, the earlier failure no longer shows.
func TestRenewalLaterSuccessClearsEarlierFailure(t *testing.T) {
	log := "2026-04-19 00:00:01,000:ERROR:certbot._internal.renewal:Failed to renew certificate example.net with error: timeout\n" +
		"2026-04-20 00:00:01,000:INFO:certbot._internal.renewal:Congratulations, all renewals succeeded\n"
	res := newResult()
	applyRenewalStatus(res, activeTimer, log)
	if res.LeStatusClass != "ok" || res.LeStatus != "更新成功" {
		t.Fatalf("status = %q/%q, want 更新成功/ok", res.LeStatus, res.LeStatusClass)
	}
}

// With no log lines, an active timer still reports as running.
func TestRenewalTimerActiveWithoutLog(t *testing.T) {
	res := newResult()
	applyRenewalStatus(res, activeTimer, "")
	if res.LeStatusClass != "ok" || res.LeStatus != "タイマー稼働中" {
		t.Fatalf("status = %q/%q, want タイマー稼働中/ok", res.LeStatus, res.LeStatusClass)
	}
}
