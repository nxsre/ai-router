package common

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
)

// globalOutboundURLCheck 在 ValidateURLWithFetchSetting / ValidateURLForRatioSyncFetch 开头执行；
// 由 setting/system_setting 在 init 中注册，对全站带 URL 的出站请求做统一白名单约束。
var (
	globalOutboundURLCheck func(string) error
	outboundCheckMu        sync.RWMutex
)

// SetGlobalOutboundURLCheck 由 system_setting 在 init 时注入；传 nil 可关闭（仅调试用）
func SetGlobalOutboundURLCheck(fn func(string) error) {
	outboundCheckMu.Lock()
	defer outboundCheckMu.Unlock()
	globalOutboundURLCheck = fn
}

func runGlobalOutboundCheck(urlStr string) error {
	outboundCheckMu.RLock()
	fn := globalOutboundURLCheck
	outboundCheckMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(urlStr)
}

// RunGlobalOutboundURLCheck 在任意服务端代发 HTTP/WebSocket 请求前调用：若启用了全局出站白名单则校验 URL，未启用则直接通过。
func RunGlobalOutboundURLCheck(urlStr string) error {
	return runGlobalOutboundCheck(urlStr)
}

// MatchURLHostAgainstOutboundWhitelist 全局出站 URL 白名单：仅允许 http(s)；主机名为 IP 时仅匹配 IP 列表，为主机名时先匹配域名列表，否则在配置了 IP 列表时解析 A/AAAA 后匹配 CIDR/单 IP。
// enabled 为 false 时直接通过。enabled 且域名、IP 列表均为空时拒绝（需至少一条规则）。
func MatchURLHostAgainstOutboundWhitelist(urlStr string, enabled bool, domainList, ipList []string) error {
	if !enabled {
		return nil
	}
	if len(domainList) == 0 && len(ipList) == 0 {
		return fmt.Errorf("全局出站 URL 白名单已开启但未配置任何域名或 IP 段，请在系统设置中维护白名单后重试")
	}
	u, err := url.Parse(urlStr)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	// 与 WebSocket 中继（wss://）一致，禁止 file、gopher 等协议
	if u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss" {
		return fmt.Errorf("仅允许 http、https、ws、wss 协议，当前为 %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("url 中缺少 host")
	}

	if ip := net.ParseIP(host); ip != nil {
		if len(ipList) == 0 {
			return fmt.Errorf("使用 IP 直链的 URL 未在白名单的 IP 段内（且未配置 IP 白名单）: %s", ip)
		}
		if IsIpInCIDRList(ip, ipList) {
			return nil
		}
		return fmt.Errorf("IP %s 不在出站白名单的 IP/CIDR 列表中", ip)
	}

	if len(domainList) > 0 && outboundHostMatchesDomainList(host, domainList) {
		return nil
	}
	if len(ipList) > 0 {
		ips, lerr := net.LookupIP(host)
		if lerr != nil {
			return fmt.Errorf("解析域名失败: %w", lerr)
		}
		for _, a := range ips {
			if IsIpInCIDRList(a, ipList) {
				return nil
			}
		}
	}
	return fmt.Errorf("主机名 %q 未命中出站白名单的域名或解析 IP 段", host)
}

func outboundHostMatchesDomainList(domain string, list []string) bool {
	if len(list) == 0 {
		return false
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	for _, item := range list {
		item = strings.ToLower(strings.TrimSpace(item))
		if item == "" {
			continue
		}
		if domain == item {
			return true
		}
		if strings.HasPrefix(item, "*.") {
			suffix := strings.TrimPrefix(item, "*.")
			if strings.HasSuffix(domain, "."+suffix) || domain == suffix {
				return true
			}
		}
	}
	return false
}
