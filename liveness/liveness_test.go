package liveness

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

const th = 15 * time.Minute

func TestDecide(t *testing.T) {
	downAt := t0.Add(-10 * time.Minute)

	cases := []struct {
		name string
		in   Input
		want Result
	}{
		{
			name: "1 通も受け取っていない相手は判定しない",
			in:   Input{Threshold: th, Now: t0},
			want: Result{},
		},
		{
			name: "報告が新しければ欠報ではない",
			in:   Input{LastSeen: t0.Add(-time.Minute), Threshold: th, Now: t0},
			want: Result{Judged: true, Silence: time.Minute},
		},
		{
			name: "ちょうど閾値は欠報にしない（超えたら欠報）",
			in:   Input{LastSeen: t0.Add(-th), Threshold: th, Now: t0},
			want: Result{Judged: true, Silence: th},
		},
		{
			name: "閾値を超えた最初の判定は、欠報を通知する",
			in:   Input{LastSeen: t0.Add(-th - time.Second), Threshold: th, Now: t0},
			want: Result{Judged: true, Down: true, DownSince: t0, Silence: th + time.Second, Notify: KindDown},
		},
		{
			name: "欠報を通知済みなら、欠報が続いても再通知しない",
			in: Input{
				LastSeen: t0.Add(-time.Hour), Threshold: th,
				DownSince: downAt, Notified: NotifiedDown, Now: t0,
			},
			want: Result{Judged: true, Down: true, DownSince: downAt, Silence: time.Hour},
		},
		{
			name: "欠報の通知が届いていなければ、次の判定でもう一度通知する",
			in: Input{
				LastSeen: t0.Add(-time.Hour), Threshold: th,
				DownSince: downAt, Notified: NotifiedNone, Now: t0,
			},
			want: Result{Judged: true, Down: true, DownSince: downAt, Silence: time.Hour, Notify: KindDown},
		},
		{
			name: "復帰を通知済みの相手がまた欠報したら、欠報を通知する",
			in: Input{
				LastSeen: t0.Add(-time.Hour), Threshold: th,
				Notified: NotifiedUp, Now: t0,
			},
			want: Result{Judged: true, Down: true, DownSince: t0, Silence: time.Hour, Notify: KindDown},
		},
		{
			name: "欠報を通知済みの相手から報告が戻ったら、復帰を通知する",
			in: Input{
				LastSeen: t0.Add(-time.Minute), Threshold: th,
				DownSince: downAt, Notified: NotifiedDown, Now: t0,
			},
			want: Result{Judged: true, Silence: time.Minute, Notify: KindRecovered},
		},
		{
			name: "欠報を通知していない相手の復帰は通知しない",
			in: Input{
				LastSeen: t0.Add(-time.Minute), Threshold: th,
				DownSince: downAt, Notified: NotifiedNone, Now: t0,
			},
			want: Result{Judged: true, Silence: time.Minute},
		},
		{
			name: "復帰を通知済みなら、健全なあいだは何も通知しない",
			in: Input{
				LastSeen: t0.Add(-time.Minute), Threshold: th,
				Notified: NotifiedUp, Now: t0,
			},
			want: Result{Judged: true, Silence: time.Minute},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(tc.in)
			if got.Judged != tc.want.Judged {
				t.Errorf("Judged = %v, want %v", got.Judged, tc.want.Judged)
			}
			if got.Down != tc.want.Down {
				t.Errorf("Down = %v, want %v", got.Down, tc.want.Down)
			}
			if !got.DownSince.Equal(tc.want.DownSince) {
				t.Errorf("DownSince = %v, want %v", got.DownSince, tc.want.DownSince)
			}
			if got.Silence != tc.want.Silence {
				t.Errorf("Silence = %v, want %v", got.Silence, tc.want.Silence)
			}
			if got.Notify != tc.want.Notify {
				t.Errorf("Notify = %q, want %q", got.Notify, tc.want.Notify)
			}
		})
	}
}

func TestAfter(t *testing.T) {
	cases := []struct {
		name      string
		prev      Notified
		delivered Kind
		want      Notified
	}{
		{"欠報が届いたら、欠報を通知済みにする", NotifiedNone, KindDown, NotifiedDown},
		{"復帰が届いたら、復帰を通知済みにする", NotifiedDown, KindRecovered, NotifiedUp},
		{"何も届いていなければ、前のまま", NotifiedDown, KindNone, NotifiedDown},
		{"何も届いていなければ、前のまま（未通知）", NotifiedNone, KindNone, NotifiedNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := After(tc.prev, tc.delivered); got != tc.want {
				t.Errorf("After(%q, %q) = %q, want %q", tc.prev, tc.delivered, got, tc.want)
			}
		})
	}
}

// 保存される文字列は、別の受け手の保存物と行き来するので固定する。
func TestStoredValuesAreStable(t *testing.T) {
	if NotifiedNone != "" || NotifiedDown != "down" || NotifiedUp != "up" {
		t.Fatalf("Notified の文字列が変わった: %q %q %q", NotifiedNone, NotifiedDown, NotifiedUp)
	}
	if KindNone != "" || KindDown != "down" || KindRecovered != "recovered" {
		t.Fatalf("Kind の文字列が変わった: %q %q %q", KindNone, KindDown, KindRecovered)
	}
}
