package render

type Theme struct {
	Canvas, Card, CardBorder, Inner, InnerBorder                                      string
	Footer, FooterBorder, FooterText, FooterPill, FooterPillInk                       string
	Primary, PrimaryInk, Secondary, SecondaryBorder, SecondaryInk                     string
	Chip, ChipBorder, ChipInk, Subchip, SubchipInk                                    string
	OTP, Item                                                                         string
	RadiusCard, RadiusInner, RadiusButton                                             string
	DarkCanvas, DarkCard, DarkCardBorder, DarkInner, DarkInnerBorder                  string
	DarkFooter, DarkFooterBorder, DarkFooterText, DarkFooterPill, DarkFooterPillInk   string
	DarkPrimary, DarkPrimaryInk, DarkSecondary, DarkSecondaryBorder, DarkSecondaryInk string
	Accents                                                                           map[string]string
}

func cleanTheme() Theme {
	return Theme{Canvas: "#F5F5F7", Card: "#FFFFFF", CardBorder: "#E5E7EB", Inner: "#FAFBFC", InnerBorder: "#E6EBF2", Footer: "#F3F5F8", FooterBorder: "#ECEFF4", FooterText: "#9CA3AF", FooterPill: "#E8ECF1", FooterPillInk: "#838D9D", Primary: "#111827", PrimaryInk: "#FFFFFF", Secondary: "#FFFFFF", SecondaryBorder: "#D5DCE4", SecondaryInk: "#1E293B", Chip: "#FFFFFF", ChipBorder: "#DCE3EC", ChipInk: "#0F172A", Subchip: "#EFF2F6", SubchipInk: "#64748B", OTP: "#FFFFFF", Item: "#FFFFFF", RadiusCard: "14px", RadiusInner: "12px", RadiusButton: "12px", DarkCanvas: "#0B0F17", DarkCard: "#141923", DarkCardBorder: "#242C3B", DarkInner: "#18202E", DarkInnerBorder: "#273142", DarkFooter: "#111722", DarkFooterBorder: "#202938", DarkFooterText: "#64748B", DarkFooterPill: "#1A2333", DarkFooterPillInk: "#7D8DA6", DarkPrimary: "#F8FAFC", DarkPrimaryInk: "#0F172A", DarkSecondary: "#1E2738", DarkSecondaryBorder: "#334155", DarkSecondaryInk: "#E2E8F0", Accents: map[string]string{"critical": "#DC2626", "warning": "#D97706", "resolved": "#16A34A", "verification": "#2563EB", "notice": "#475569"}}
}
func slateTheme() Theme {
	t := cleanTheme()
	t.Canvas = "#EEF2F7"
	t.Card = "#F8FAFC"
	t.CardBorder = "#CBD5E1"
	t.Inner = "#F1F5F9"
	t.InnerBorder = "#CBD5E1"
	t.Primary = "#1E3A5F"
	t.Secondary = "#F8FAFC"
	t.SecondaryBorder = "#94A3B8"
	t.Accents = map[string]string{"critical": "#B91C1C", "warning": "#B45309", "resolved": "#15803D", "verification": "#1D4ED8", "notice": "#334155"}
	return t
}
func minimalTheme() Theme {
	t := cleanTheme()
	t.Canvas = "#FFFFFF"
	t.Card = "#FFFFFF"
	t.CardBorder = "#D1D5DB"
	t.Inner = "#FFFFFF"
	t.InnerBorder = "#D1D5DB"
	t.Footer = "#FFFFFF"
	t.FooterBorder = "#E5E7EB"
	t.Primary = "#000000"
	t.Secondary = "#FFFFFF"
	t.SecondaryBorder = "#9CA3AF"
	t.Accents = map[string]string{"critical": "#000000", "warning": "#374151", "resolved": "#4B5563", "verification": "#111827", "notice": "#6B7280"}
	return t
}
func GetTheme(name string) Theme {
	switch lower(name) {
	case "slate":
		return slateTheme()
	case "minimal":
		return minimalTheme()
	default:
		return cleanTheme()
	}
}
