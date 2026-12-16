// Package liveness は、最後の報告の時刻から「欠報した」「復帰した」を判定する計算だけを持つ。
//
// 保存も通知も持たない。入力は呼び出し側が持っている状態（最後の報告の時刻・
// 欠報と判定した時刻・前回どちらを知らせたか）で、出力は「いま欠報か」と
// 「いま出すべき知らせ」。monitor（core/receiver の Checker）と、このパッケージを
// 取り込むほかの受け手が、同じ計算を使うために切り出した。同じ計算を別の場所へ写さない。
//
// 「繰り返し鳴らさない」ことが主目的なので、知らせるかどうかは現在の状態ではなく
// **前回どちらを知らせたか**（Notified）で決める。知らせを届けられたときだけ、
// 呼び出し側が After で Notified を進める。届けられなかった遷移は Notified が
// 進まないので、次の Decide でもう一度出る。
package liveness

import "time"

// Notified は「その相手についてどちらの遷移を知らせ済みか」を表す。
//
// 呼び出し側が保存する値（monitor では state.json の "notified"）なので、
// 文字列を変えると、保存済みの状態が読めなくなる。
type Notified string

const (
	// NotifiedNone はまだ一度も遷移を知らせていない状態。
	NotifiedNone Notified = ""
	// NotifiedDown は欠報を知らせ済み。復帰するまで知らせ直さない。
	NotifiedDown Notified = "down"
	// NotifiedUp は復帰を知らせ済み。次に欠報するまで知らせ直さない。
	NotifiedUp Notified = "up"
)

// Kind は、いま出すべき知らせの種類。
type Kind string

const (
	// KindNone は「出す知らせが無い」。
	KindNone Kind = ""
	// KindDown は「生存 → 欠報」の遷移。
	KindDown Kind = "down"
	// KindRecovered は「欠報 → 復帰」の遷移。
	KindRecovered Kind = "recovered"
)

// Input は 1 つの相手についての判定の入力。
type Input struct {
	// LastSeen は最後に報告を受け取った時刻。ゼロ値は「1 通も受け取っていない」。
	LastSeen time.Time
	// Threshold は欠報と判定するまでの無通信時間。これを**超えた**ら欠報。
	Threshold time.Duration
	// DownSince は前回までに欠報と判定した時刻。生存中はゼロ値。
	DownSince time.Time
	// Notified は前回どちらの遷移を知らせたか。
	Notified Notified
	// Now は判定する時刻。
	Now time.Time
}

// Result は判定の結果。
type Result struct {
	// Judged は判定したか。1 通も受け取っていない相手は判定しない（false）。
	// false のとき、ほかの値はすべてゼロ値で、呼び出し側は状態を変えない。
	Judged bool
	// Down はいま欠報か。
	Down bool
	// DownSince は欠報と判定した時刻。欠報が続いている間は入力の値を保ち、
	// 生存中はゼロ値。
	DownSince time.Time
	// Silence は最後の報告からの無通信時間。
	Silence time.Duration
	// Notify はいま出すべき知らせ。無ければ KindNone。
	Notify Kind
}

// Decide は 1 つの相手の欠報・復帰を判定する。
//
// LastSeen がゼロ値（1 通も受け取っていない）の相手は判定しない。受け手を
// 建てたばかりの時刻を起点に、まだ設定していない相手が一斉に欠報になるのを避ける。
func Decide(in Input) Result {
	if in.LastSeen.IsZero() {
		return Result{}
	}

	silence := in.Now.Sub(in.LastSeen)
	down := silence > in.Threshold

	downSince := in.DownSince
	if down && downSince.IsZero() {
		downSince = in.Now
	}
	if !down {
		downSince = time.Time{}
	}

	res := Result{Judged: true, Down: down, DownSince: downSince, Silence: silence}
	switch {
	case down && in.Notified != NotifiedDown:
		res.Notify = KindDown
	case !down && in.Notified == NotifiedDown:
		res.Notify = KindRecovered
	}
	return res
}

// After は、delivered の知らせを**届けられたあと**の Notified を返す。
//
// 届けられなかったときは呼ばず、prev のままにする。送れなかったものを
// 送れたことにすると、その欠報は永久に誰にも届かない。
func After(prev Notified, delivered Kind) Notified {
	switch delivered {
	case KindDown:
		return NotifiedDown
	case KindRecovered:
		return NotifiedUp
	}
	return prev
}
