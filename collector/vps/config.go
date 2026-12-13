// Package vps は Linux の VPS 向け collector をまとめる。
//
// monitor を載せるサーバー自身も見たいので、共有ホスティング向けの rental と別に
// この一式を持つ。特定の製品（グループウェア・チャット基盤など）に紐づく収集は
// ここには置かない。置くと「その製品を使っていない人には常に空の項目」が増える。
package vps

import (
	"context"

	"github.com/ishizakahiroshi/heartpost/collector"
)

// Config は vps collector 群へ渡す設定。
//
// 汎用に保つため、**特定の製品名を持つフィールドを足さない**。監視したいサービスは
// ServiceNames に systemd のユニット名で並べる。ログの場所も製品ごとの定数ではなく
// パスで受け取る。
type Config struct {
	// AgentID は送信元の識別子。ログの出力先を分けるのに使う。
	AgentID string

	// ServiceNames は systemctl で状態を見るユニット名の一覧。
	// 例: ["nginx", "sshd", "cron"]
	ServiceNames []string

	// Paths は読みたいログとデータの置き場。空なら該当 collector は取得不可として nil を返す。
	Paths PathConfig

	// Rules は各ログを何行さかのぼるか。0 なら collector 側の既定を使う。
	Rules RulesConfig

	// Domain は SSL 証明書を確認する対象ドメイン。空なら ssl collector は何も返さない。
	Domain string

	// RenewTimer は証明書更新タイマーの systemd ユニット名。空なら certbot.timer を見る。
	RenewTimer string

	// AIProcessNames は activity collector が AI 作業プロセスとして検出するコマンド名の一覧。
	// 空なら activity.DefaultAIProcessNames を使う。
	AIProcessNames []string
}

// PathConfig は collector が読むファイルとディレクトリ。
type PathConfig struct {
	// AuthLog は SSH の認証ログ（例: /var/log/auth.log）。
	AuthLog string
	// NginxLog は nginx のアクセスログ（例: /var/log/nginx/access.log）。
	NginxLog string
	// HTTPOutcomeLogs は httpoutcome の受領記録（JSONL）のパス。空なら http_outcome collector は何も返さない。
	// 各ファイルは所有者・symlink・書込権限の検査に通ったものだけ読む。
	HTTPOutcomeLogs []string
	// HTTPOutcomeTrustedOwners は受領記録ファイルの所有者として追加で信頼するユーザー名または数値 uid。
	// 空なら実行ユーザー自身が所有するファイルだけを読む。root は暗黙には信頼しない。
	HTTPOutcomeTrustedOwners []string
	// DataDir は collector が前回値や抽出結果を置く作業ディレクトリ。
	// nginx・ssh・http_outcome は、読むログがあるのに空ならエラーを返す。
	DataDir string
}

// DefaultLogLines は AuthLogLines / NginxLogLines が 0 以下のときに読む行数。
const DefaultLogLines = 2000

// RulesConfig は各ログをさかのぼる行数。
type RulesConfig struct {
	// AuthLogLines / NginxLogLines は 0 以下なら DefaultLogLines。
	AuthLogLines  int
	NginxLogLines int
	// HTTPOutcomeLogLines は受領記録ファイル 1 つあたり 1 回に読む行数の上限。0 なら 5000。
	HTTPOutcomeLogLines int
}

// Collector は vps collector が実装するインターフェース。
//
// 共有コアの collector.Collector と形が違うのは、渡す設定が違うだけ。
// agent 側では Adapt で共通の形へ包んで 1 本のリストに並べる。
type Collector interface {
	// Name は collector の識別名。agent.toml の [collectors.jobs] のキーと一致させる。
	Name() string
	// Collect はデータを集める。取得対象が無い場合は (nil, nil) を返す。
	Collect(cfg Config) (interface{}, error)
}

// Adapt は vps collector を共有コアのインターフェースへ包む。
// vps 側の設定はここで閉じ込めるので、agent は rental と vps を同じリストで扱える。
func Adapt(c Collector, cfg Config) collector.Collector {
	return &adapter{inner: c, cfg: cfg}
}

type adapter struct {
	inner Collector
	cfg   Config
}

func (a *adapter) Name() string { return a.inner.Name() }

func (a *adapter) Collect(_ collector.Config) (interface{}, error) {
	return a.inner.Collect(a.cfg)
}

// CollectContext is optional for existing VPS collectors. Those supporting it
// receive the agent's run deadline rather than outliving a canceled run.
func (a *adapter) CollectContext(ctx context.Context, _ collector.Config) (interface{}, error) {
	if c, ok := a.inner.(interface {
		CollectContext(context.Context, Config) (interface{}, error)
	}); ok {
		return c.CollectContext(ctx, a.cfg)
	}
	return a.inner.Collect(a.cfg)
}
