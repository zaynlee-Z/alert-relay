package render

import "fmt"

type LocalePack struct {
	Critical, Warning, Resolved, Verification, Notice string
	OTPLabel, OTPHint, CopyButtonPrefix               string
	RepeatTooltip                                     string
	DefaultAction, DefaultOpen                        string
	Untitled                                          string
	HostLabel, TimeLabel, SourceLabel, RouteLabel     string
	EventIDLabel                                      string
}

var localePacks = map[string]LocalePack{
	"zh": {Critical: "严重", Warning: "警告", Resolved: "已恢复", Verification: "验证码", Notice: "通知", OTPLabel: "一次性验证码", OTPHint: "单击或长按选中复制", CopyButtonPrefix: "复制验证码", RepeatTooltip: "近期重复 %d 次", DefaultAction: "查看详情", DefaultOpen: "打开链接", Untitled: "未命名通知", HostLabel: "主机", TimeLabel: "时间", SourceLabel: "来源", RouteLabel: "路由", EventIDLabel: "事件 ID"},
	"en": {Critical: "CRITICAL", Warning: "WARNING", Resolved: "RESOLVED", Verification: "CODE", Notice: "NOTICE", OTPLabel: "VERIFICATION CODE", OTPHint: "Click or tap & hold to copy", CopyButtonPrefix: "Copy Code", RepeatTooltip: "Repeated %d times", DefaultAction: "View Details", DefaultOpen: "Open Link", Untitled: "Untitled notification", HostLabel: "Host", TimeLabel: "Time", SourceLabel: "Source", RouteLabel: "Route", EventIDLabel: "Event ID"},
}

func GetLocale(name string) LocalePack {
	if p, ok := localePacks[lower(name)]; ok {
		return p
	}
	return localePacks["zh"]
}
func (p LocalePack) Repeat(n int) string { return fmt.Sprintf(p.RepeatTooltip, n) }
