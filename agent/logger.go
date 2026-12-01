package agent

import (
	"fmt"
	"io"
	"log"
	"os"
)

// rotatingWriter はログが max を超えたら切り捨てる書き込み先。
//
// 世代を残さず truncate するのは、共有ホスティングのホームは容量が小さく、
// 監視の道具がディスクを食って本体を巻き添えにするのが最悪だから。
// 過去ログを長く残したい用途はここでは持たない（監視の記録は monitor 側にある）。
type rotatingWriter struct {
	path    string
	maxSize int64
	file    *os.File
}

// logFileMode はログファイルの権限。dry-run のログには crontab の行やコマンド行が
// 入るので、共有ホスティングの同居ユーザーに読ませない。
const logFileMode os.FileMode = 0o600

func NewRotatingWriter(path string, maxSize int64) (io.WriteCloser, error) {
	f, err := openLogFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}
	return &rotatingWriter{path: path, maxSize: maxSize, file: f}, nil
}

// openLogFile は path を開き、既にある通常ファイルの権限も logFileMode へ締める。
// OpenFile の mode は新しく作るときにしか効かないので、前の版が 0644 で作った
// ファイルはここで Chmod しないと開いたままになる。
//
// /dev/stderr のような通常ファイル以外は触らない。Chmod に失敗しても（他人の持ち物の
// ファイルなど）ログは開いたまま使う。ログの権限のために heartbeat を止めない。
func openLogFile(path string, flag int) (*os.File, error) {
	f, err := os.OpenFile(path, flag, logFileMode)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&^logFileMode != 0 {
		_ = f.Chmod(logFileMode)
	}
	return f, nil
}

func (w *rotatingWriter) Write(p []byte) (int, error) {
	info, err := w.file.Stat()
	if err == nil && info.Size() >= w.maxSize {
		w.file.Close()
		f, err := openLogFile(w.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY)
		if err != nil {
			return 0, fmt.Errorf("rotate log file: %w", err)
		}
		w.file = f
	}
	return w.file.Write(p)
}

func (w *rotatingWriter) Close() error {
	return w.file.Close()
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// setupLogger は log_file が指定されていればそこへ、無ければ stderr へ書くロガーを返す。
//
// ファイル指定時に stderr へも書かないのは、cron が stderr をメールで送る環境が多く、
// 5 分おきに正常ログのメールが届く事故になるため。異常は monitor 側の欠報検知で気づく。
func OpenLogger(logFile string, logMaxBytes int64) (*log.Logger, io.Closer, error) {
	if logFile == "" {
		return log.New(os.Stderr, "", log.LstdFlags), nopCloser{}, nil
	}

	rw, err := NewRotatingWriter(logFile, logMaxBytes)
	if err != nil {
		return nil, nil, err
	}
	return log.New(rw, "", log.LstdFlags), rw, nil
}
