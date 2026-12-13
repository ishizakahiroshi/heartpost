// Package agentbuild は、Agent のバイナリに入った自分のビルド情報を報告に載せる。
//
// Monitor は、届いた commit を自分の commit と比べて、配り漏れの Agent を見つける。
// 値は runtime/debug.ReadBuildInfo から取るだけで、外部コマンドもファイルも読まない。
// ビルド情報の無いバイナリ（-buildvcs=false や、VCS を読めない場所でのビルド）は
// revision が空になる。受け取る側はそれを「分からない」として扱う。
package agentbuild

import (
	"runtime/debug"

	"github.com/ishizakahiroshi/heartpost/collector"
)

// Name は報告の collectors の中での名前で、agent.toml の [collectors.jobs] のキーでもある。
const Name = "agent_build"

const heartpostModule = "github.com/ishizakahiroshi/heartpost"

// Result は 1 回分の報告の値。
type Result struct {
	// Revision は VCS の commit（git なら 40 桁）。埋め込まれていなければ空。
	Revision string `json:"revision"`
	// Modified は、ビルドした作業ツリーにコミットしていない変更があったか（vcs.modified）。
	Modified bool `json:"modified"`
	// VCSTime は commit の時刻（vcs.time・RFC3339）。無ければ省く。
	VCSTime string `json:"vcs_time,omitempty"`
	// GoVersion はビルドに使った Go の版。
	GoVersion string `json:"go_version"`
	// Module は main パッケージのモジュールのパス。
	Module string `json:"module"`
	// Heartpost は、このバイナリに入っている heartpost の版。分からなければ空。
	Heartpost string `json:"heartpost_version"`
}

// readBuildInfo はテストで差し替える。
var readBuildInfo = debug.ReadBuildInfo

// Read は、動いているバイナリのビルド情報を返す。取れなければ空の Result を返す。
func Read() Result {
	info, ok := readBuildInfo()
	if !ok || info == nil {
		return Result{}
	}
	r := Result{GoVersion: info.GoVersion, Module: info.Main.Path}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			r.Revision = s.Value
		case "vcs.modified":
			r.Modified = s.Value == "true"
		case "vcs.time":
			r.VCSTime = s.Value
		}
	}
	if info.Main.Path == heartpostModule {
		r.Heartpost = info.Main.Version
		return r
	}
	for _, d := range info.Deps {
		if d == nil || d.Path != heartpostModule {
			continue
		}
		r.Heartpost = d.Version
		if d.Replace != nil && d.Replace.Version != "" {
			r.Heartpost = d.Replace.Version
		}
		break
	}
	return r
}

// Collector は Read の結果を "agent_build" として報告する。
type Collector struct{}

// Name は collector の名前を返す。
func (Collector) Name() string { return Name }

// Collect はビルド情報を返す。失敗はしない（取れなければ空の値を返す）。
func (Collector) Collect(collector.Config) (interface{}, error) { return Read(), nil }
