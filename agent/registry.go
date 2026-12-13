package agent

import (
	"github.com/ishizakahiroshi/heartpost/collector"
	"github.com/ishizakahiroshi/heartpost/collector/agentbuild"
	"github.com/ishizakahiroshi/heartpost/collector/rental"
	"github.com/ishizakahiroshi/heartpost/collector/vps"
	"github.com/ishizakahiroshi/heartpost/collector/vps/activity"
	"github.com/ishizakahiroshi/heartpost/collector/vps/cron"
	"github.com/ishizakahiroshi/heartpost/collector/vps/httpoutcome"
	"github.com/ishizakahiroshi/heartpost/collector/vps/inventory"
	"github.com/ishizakahiroshi/heartpost/collector/vps/nginx"
	"github.com/ishizakahiroshi/heartpost/collector/vps/process"
	"github.com/ishizakahiroshi/heartpost/collector/vps/services"
	"github.com/ishizakahiroshi/heartpost/collector/vps/ssh"
	"github.com/ishizakahiroshi/heartpost/collector/vps/ssl"
	"github.com/ishizakahiroshi/heartpost/collector/vps/system"
	"github.com/ishizakahiroshi/heartpost/collector/vps/updates"
)

// registeredCollectors は agent.type に応じた collector を実行順に返す。
//
// 並び順は「外部コマンドを叩かない or 軽いものから」。全体タイムアウトに
// かかったときでも、素早く取れる値だけは入ったレポートが残るようにする。
// ここに載る名前が agent.toml の [collectors.jobs] のキーになる。
//
// **常時有効の collector は置かない。** どれも [collectors.jobs] で切れる。
// nginx が入っていないホストで nginx collector が毎回走る意味は無いし、
// 切れないと「対象外なのにエラーが出続ける」ログを人が読み飛ばすようになる。
func DefaultCollectors(cfg *AgentConfig) []collector.Collector {
	if cfg.Agent.Type == "vps" {
		return vpsCollectors(cfg)
	}
	return RentalCollectors()
}

// RentalCollectors returns the standard ordered shared-hosting collector set.
func RentalCollectors() []collector.Collector {
	return []collector.Collector{
		&agentbuild.Collector{},
		&rental.HostCollector{},
		&rental.LoadavgCollector{},
		&rental.MemoryCollector{},
		&rental.DiskCollector{},
		&rental.CronCollector{},
		&rental.ProcessCollector{},
		&rental.CPUCollector{},
		&rental.NetworkCollector{},
		&rental.ApacheLogCollector{},
	}
}

func vpsCollectors(cfg *AgentConfig) []collector.Collector {
	vc := vps.Config{
		AgentID:      cfg.Agent.ID,
		ServiceNames: append([]string(nil), cfg.VPS.ServiceNames...),
		Paths: vps.PathConfig{
			AuthLog:  cfg.VPS.AuthLog,
			NginxLog: cfg.VPS.NginxLog,

			HTTPOutcomeLogs:          cfg.VPS.HTTPOutcomeLogs,
			HTTPOutcomeTrustedOwners: append([]string(nil), cfg.VPS.HTTPOutcomeTrustedOwners...),
			DataDir:                  cfg.VPS.DataDir,
		},
		Rules: vps.RulesConfig{
			AuthLogLines:  cfg.VPS.AuthLogLines,
			NginxLogLines: cfg.VPS.NginxLogLines,

			HTTPOutcomeLogLines: cfg.VPS.HTTPOutcomeLogLines,
		},
		Domain:         cfg.VPS.Domain,
		RenewTimer:     cfg.VPS.RenewTimer,
		AIProcessNames: append([]string(nil), cfg.VPS.ActivityAIProcesses...),
	}

	inner := []vps.Collector{
		&system.Collector{},
		&process.Collector{},
		&cron.Collector{},
		&services.Collector{},
		&ssl.Collector{},
		&ssh.Collector{},
		&nginx.Collector{},
		&httpoutcome.Collector{},
		&updates.Collector{},
	}

	// Inventory is opt-in and is never registered for rental agents.
	if cfg.Collectors.Jobs["inventory"] {
		inner = append(inner, &inventory.Collector{IncludePackageSources: cfg.VPS.InventoryPackageSources})
	}
	// Activity (live SSH sessions, AI processes, sudo/SSH timeline) is opt-in.
	if cfg.Collectors.Jobs["activity"] {
		inner = append(inner, &activity.Collector{})
	}

	out := make([]collector.Collector, 0, len(inner)+1)
	// The build information reads no files and runs no commands, so it goes first.
	out = append(out, &agentbuild.Collector{})
	for _, c := range inner {
		out = append(out, vps.Adapt(c, vc))
	}
	return out
}
