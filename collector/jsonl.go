package collector

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"sync/atomic"
)

// JSONLLogCollector[T] は「ログを tail → 行を T にパース → 既存 jsonl との重複を除外 →
// 新規だけ jsonl へ追記 → サイズ超過でローテート」という、ログを読む collector が
// どれも必要とするパターンを 1 箇所に集約するテンプレート。
// 各 collector は ParseLine（1 行 → (T, ok)）と SeenKey（T → 重複判定キー）だけ渡し、
// regex とフィールドの対応づけに専念できる。
type JSONLLogCollector[T any] struct {
	// JSONLPath は追記先 jsonl（例: <DataDir>/logs/ssh.jsonl）。
	JSONLPath string
	// MaxBytes はローテート閾値（超過で path+".1" へリネーム）。0 なら 10MB。
	MaxBytes int64
	// ParseLine は元ログの 1 行を T に変換する。対象外行は ok=false を返す。
	ParseLine func(line string) (T, bool)
	// SeenKey は重複判定用キーを返す。
	SeenKey func(T) string
	// CountDuplicates が true なら、同じキーの行を 1 件にまとめず、回数で数える
	// （記録済みの回数を超えた分だけを新規とする）。キーが 1 件ごとに一意でないログ
	// （同じ秒・同じ送信元の別の試行が同じキーになる ssh や nginx）で使う。
	CountDuplicates bool
}

// LoadSeen は JSONLPath と、ローテート済みの JSONLPath+".1" を読んで既存レコードの
// SeenKey 集合を返す。.1 も読むのは、ローテートの直後に記憶が空になり、元ログの
// 末尾の既送分を新規として送り直さないため。
func (c *JSONLLogCollector[T]) LoadSeen() map[string]struct{} {
	seen := make(map[string]struct{})
	c.eachRecord(func(v T) { seen[c.SeenKey(v)] = struct{}{} })
	return seen
}

// loadSeenCounts は LoadSeen と同じファイルを読み、キーごとの記録件数を返す。
func (c *JSONLLogCollector[T]) loadSeenCounts() map[string]int {
	counts := make(map[string]int)
	c.eachRecord(func(v T) { counts[c.SeenKey(v)]++ })
	return counts
}

func (c *JSONLLogCollector[T]) eachRecord(fn func(T)) {
	for _, path := range []string{c.JSONLPath + ".1", c.JSONLPath} {
		f, err := os.Open(path)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, ScannerBufferBytes), ScannerBufferBytes)
		for sc.Scan() {
			var v T
			if json.Unmarshal(sc.Bytes(), &v) == nil {
				fn(v)
			}
		}
		f.Close()
	}
}

// ParseTail は logPath の末尾 maxLines 行を読み、ParseLine でパースし、seen と重複しない
// 新規レコードだけを返す。seen には返したレコードのキーも追加する（同一バッチ内重複も除外）。
func (c *JSONLLogCollector[T]) ParseTail(logPath string, maxLines int, seen map[string]struct{}) ([]T, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	lines, err := TailLinesReader(f, maxLines)
	if err != nil {
		return nil, err
	}

	var out []T
	for _, line := range lines {
		v, ok := c.ParseLine(line)
		if !ok {
			continue
		}
		key := c.SeenKey(v)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

// AppendJSONL は records を JSONLPath へ 1 行 1 レコードで追記する。
func (c *JSONLLogCollector[T]) AppendJSONL(records []T) error {
	if len(records) == 0 {
		return nil
	}
	f, err := os.OpenFile(c.JSONLPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	w := bufio.NewWriter(f)
	for _, r := range records {
		b, err := json.Marshal(r)
		if err != nil {
			continue
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	return w.Flush()
}

// Rotate は JSONLPath が MaxBytes を超えていればローテートする。
func (c *JSONLLogCollector[T]) Rotate() error {
	max := c.MaxBytes
	if max <= 0 {
		max = 10 * 1024 * 1024
	}
	return RotateIfNeeded(c.JSONLPath, max)
}

// Run は NewBatch → Read → Commit を順に実行し、新規レコードを返す。
// 読んだ分はその場で JSONLPath へ記録する（送れたかどうかを待たない）。
// 送信の成功の後に記録したいときは NewBatch と Batch.Commit を使う。
func (c *JSONLLogCollector[T]) Run(logPath string, maxLines int) ([]T, error) {
	b := c.NewBatch()
	records, err := b.Read(logPath, maxLines)
	if err != nil {
		return nil, err
	}
	if err := b.Commit(); err != nil {
		return nil, err
	}
	return records, nil
}

// Batch は 1 回の収集で読んだ新規レコードを、JSONLPath へ記録する（Commit）まで持つ。
// 同じ Batch で複数の元ログを読むと、重複判定の記憶を共有する。
type Batch[T any] struct {
	c       *JSONLLogCollector[T]
	seen    map[string]struct{}
	counts  map[string]int
	records []T
}

// NewBatch は JSONLPath（と .1）の既存レコードを重複判定の記憶として読み込んだ Batch を返す。
func (c *JSONLLogCollector[T]) NewBatch() *Batch[T] {
	b := &Batch[T]{c: c}
	if c.CountDuplicates {
		b.counts = c.loadSeenCounts()
	} else {
		b.seen = c.LoadSeen()
	}
	return b
}

// Read は logPath の末尾 maxLines 行から新規レコードを返し、Batch に積む。JSONLPath へはまだ書かない。
func (b *Batch[T]) Read(logPath string, maxLines int) ([]T, error) {
	var records []T
	var err error
	if b.c.CountDuplicates {
		records, err = b.c.parseTailCounted(logPath, maxLines, b.counts)
	} else {
		records, err = b.c.ParseTail(logPath, maxLines, b.seen)
	}
	if err != nil {
		return nil, err
	}
	b.records = append(b.records, records...)
	return records, nil
}

// Commit は積んだレコードを JSONLPath へ追記し、必要ならローテートする。
// 記録した分は Batch から外すので、2 回呼んでも二重に追記しない。
func (b *Batch[T]) Commit() error {
	if b == nil || len(b.records) == 0 {
		return nil
	}
	records := b.records
	b.records = nil
	if err := b.c.AppendJSONL(records); err != nil {
		return err
	}
	return b.c.Rotate()
}

// Settle は収集の終わりに呼ぶ。DeferJSONLCommit が有効（agent.Runner の Run の中）なら
// 記録をせずに Commit を返し、送信の成功の後に呼ばせる。無効ならその場で記録して nil を返す。
func (b *Batch[T]) Settle() (commit func() error, err error) {
	if DeferJSONLCommit() {
		return b.Commit, nil
	}
	return nil, b.Commit()
}

// parseTailCounted は ParseTail の CountDuplicates 版。counts に残る記録件数ぶんだけ
// 同じキーの行を既送として飛ばし、それを超えた行を新規として返す。
func (c *JSONLLogCollector[T]) parseTailCounted(logPath string, maxLines int, counts map[string]int) ([]T, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	lines, err := TailLinesReader(f, maxLines)
	if err != nil {
		return nil, err
	}

	var out []T
	for _, line := range lines {
		v, ok := c.ParseLine(line)
		if !ok {
			continue
		}
		key := c.SeenKey(v)
		if counts[key] > 0 {
			counts[key]--
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// Committer は、送信に成功してから手元の記録を確定する collector の結果が持つ。
// agent.Runner は 1 つ以上の送信先へ届いたときだけ Commit を呼ぶ（dry-run では呼ばない）。
type Committer interface {
	Commit() error
}

var deferJSONLCommit atomic.Bool

// SetDeferJSONLCommit は、JSONL ログ collector が読んだ分の記録を送信の後まで延ばすかを決める。
// agent.Runner の Run が、送信の成功の後に Committer を呼ぶ間だけ有効にする。
// 既定（無効）では、Collect の中でその場で記録する（これまでと同じ）。
func SetDeferJSONLCommit(on bool) { deferJSONLCommit.Store(on) }

// DeferJSONLCommit は SetDeferJSONLCommit の現在の値を返す。
func DeferJSONLCommit() bool { return deferJSONLCommit.Load() }

// ScannerBufferBytes は jsonl ログ collector が bufio.Scanner に与える
// 最大トークンサイズの共通定数。collector ごとに違う値を持つと
// バラついていたものを 1 箇所に統一する（C3: jsonl-collector-pattern-duplication）。

const ScannerBufferBytes = 1024 * 1024

// shutdownCh は agent のグレースフルシャットダウンを collector 内部の待機処理へ伝える
// 共有チャネル。collector の Collect は ctx を受け取らないため、素の time.Sleep を
// select で中断可能にする用途で使う（C1: blocking-sleep-ignores-shutdown）。
// main が起動時に SetShutdownCh(ctx.Done()) を呼ぶ。未設定時は閉じないチャネルを返す。

func RotateIfNeeded(path string, maxBytes int64) error {
	info, err := os.Stat(path)
	if err != nil || info.Size() <= maxBytes {
		return nil
	}
	return os.Rename(path, path+".1")
}

// TailLinesReader は io.Reader から末尾 n 行をリングバッファで返す。
// 全 collector で共用する。*os.File は io.Reader を満たすのでそのまま渡せる。
func TailLinesReader(r io.Reader, n int) ([]string, error) {
	// n<=0 だと ring[i%n] でゼロ除算 panic になるためガードする。
	if n <= 0 {
		return nil, nil
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, ScannerBufferBytes), ScannerBufferBytes)
	ring := make([]string, n)
	i, count := 0, 0
	for sc.Scan() {
		ring[i%n] = sc.Text()
		i++
		count++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if count <= n {
		return ring[:count], nil
	}
	result := make([]string, n)
	start := i % n
	for j := 0; j < n; j++ {
		result[j] = ring[(start+j)%n]
	}
	return result, nil
}
