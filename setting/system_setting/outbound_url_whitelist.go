package system_setting

import (
	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/config"
)

// OutboundURLWhitelist 全局出站 URL 白名单：开启后，所有经 common.ValidateURLWithFetchSetting 等校验的 URL 必须命中域名或 IP/CIDR 列表之一。
type OutboundURLWhitelist struct {
	Enabled bool     `json:"enabled"`
	Domains []string `json:"domains"`
	Ips     []string `json:"ips"`
}

var defaultOutboundURLWhitelist = OutboundURLWhitelist{
	Enabled: false,
	Domains: []string{},
	Ips:     []string{},
}

func init() {
	config.GlobalConfig.Register("outbound_url_whitelist", &defaultOutboundURLWhitelist)
	common.SetGlobalOutboundURLCheck(func(u string) error {
		return common.MatchURLHostAgainstOutboundWhitelist(
			u,
			defaultOutboundURLWhitelist.Enabled,
			defaultOutboundURLWhitelist.Domains,
			defaultOutboundURLWhitelist.Ips,
		)
	})
}

// GetOutboundURLWhitelist 返回当前配置（与内存中的注册对象一致，勿并发修改返回结构体字段，仅用于只读/调试）
func GetOutboundURLWhitelist() OutboundURLWhitelist {
	return defaultOutboundURLWhitelist
}
