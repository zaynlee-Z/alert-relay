package render

type KindStyle struct {
	Bar, Bg, Border, Ink, DarkBg, DarkBorder, DarkInk string
}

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
	Kinds                                                                             map[string]KindStyle
	Accents                                                                           map[string]string
}

func kindStyles(styles map[string]KindStyle) (map[string]KindStyle, map[string]string) {
	accents := make(map[string]string, len(styles))
	for kind, style := range styles {
		accents[kind] = style.Bar
	}
	return styles, accents
}

func baseTheme() Theme {
	return Theme{
		Canvas: "#F5F5F7", Card: "#FFFFFF", CardBorder: "#E5E7EB", Inner: "#FAFBFC", InnerBorder: "#E6EBF2",
		Footer: "#F3F5F8", FooterBorder: "#ECEFF4", FooterText: "#9CA3AF", FooterPill: "#E8ECF1", FooterPillInk: "#838D9D",
		Primary: "#111827", PrimaryInk: "#FFFFFF", Secondary: "#FFFFFF", SecondaryBorder: "#D5DCE4", SecondaryInk: "#1E293B",
		Chip: "#FFFFFF", ChipBorder: "#DCE3EC", ChipInk: "#0F172A", Subchip: "#EFF2F6", SubchipInk: "#64748B", OTP: "#FFFFFF", Item: "#FFFFFF",
		RadiusCard: "14px", RadiusInner: "12px", RadiusButton: "12px",
		DarkCanvas: "#0B0F17", DarkCard: "#141923", DarkCardBorder: "#242C3B", DarkInner: "#18202E", DarkInnerBorder: "#273142",
		DarkFooter: "#111722", DarkFooterBorder: "#202938", DarkFooterText: "#64748B", DarkFooterPill: "#1A2333", DarkFooterPillInk: "#7D8DA6",
		DarkPrimary: "#F8FAFC", DarkPrimaryInk: "#0F172A", DarkSecondary: "#1E2738", DarkSecondaryBorder: "#334155", DarkSecondaryInk: "#E2E8F0",
	}
}

func cleanKinds() map[string]KindStyle {
	return map[string]KindStyle{
		"critical":     {Bar: "#DC2626", Bg: "#FEF2F2", Border: "#FECACA", Ink: "#991B1B", DarkBg: "#3B1518", DarkBorder: "#7F1D1D", DarkInk: "#FCA5A5"},
		"warning":      {Bar: "#D97706", Bg: "#FFFBEB", Border: "#FDE68A", Ink: "#92400E", DarkBg: "#3A280E", DarkBorder: "#78350F", DarkInk: "#FCD34D"},
		"resolved":     {Bar: "#16A34A", Bg: "#F0FDF4", Border: "#BBF7D0", Ink: "#166534", DarkBg: "#112D1D", DarkBorder: "#14532D", DarkInk: "#86EFAC"},
		"verification": {Bar: "#4F46E5", Bg: "#EEF2FF", Border: "#C7D2FE", Ink: "#3730A3", DarkBg: "#1E1B4B", DarkBorder: "#3730A3", DarkInk: "#A5B4FC"},
		"notice":       {Bar: "#2563EB", Bg: "#EFF6FF", Border: "#BFDBFE", Ink: "#1D4ED8", DarkBg: "#122444", DarkBorder: "#1E3A8A", DarkInk: "#93C5FD"},
	}
}

func cleanTheme() Theme {
	t := baseTheme()
	t.Kinds, t.Accents = kindStyles(cleanKinds())
	return t
}

func appleTheme() Theme {
	t := baseTheme()
	t.Kinds, t.Accents = kindStyles(map[string]KindStyle{
		"critical":     {Bar: "#E11D48", Bg: "#FFF1F2", Border: "#FECDD3", Ink: "#9F1239", DarkBg: "#3B1220", DarkBorder: "#881337", DarkInk: "#FDA4AF"},
		"warning":      {Bar: "#F59E0B", Bg: "#FFFBEB", Border: "#FDE68A", Ink: "#B45309", DarkBg: "#3A280E", DarkBorder: "#78350F", DarkInk: "#FCD34D"},
		"resolved":     {Bar: "#10B981", Bg: "#ECFDF5", Border: "#A7F3D0", Ink: "#065F46", DarkBg: "#0D2B22", DarkBorder: "#065F46", DarkInk: "#6EE7B7"},
		"verification": {Bar: "#6366F1", Bg: "#EEF2FF", Border: "#C7D2FE", Ink: "#4338CA", DarkBg: "#1E1B4B", DarkBorder: "#3730A3", DarkInk: "#A5B4FC"},
		"notice":       {Bar: "#0EA5E9", Bg: "#F0F9FF", Border: "#BAE6FD", Ink: "#0369A1", DarkBg: "#0C293D", DarkBorder: "#075985", DarkInk: "#7DD3FC"},
	})
	return t
}

func githubTheme() Theme {
	t := baseTheme()
	t.Kinds, t.Accents = kindStyles(map[string]KindStyle{
		"critical":     {Bar: "#CF222E", Bg: "#FFEBE9", Border: "#FFCECB", Ink: "#A40E26", DarkBg: "#3D1418", DarkBorder: "#8E1519", DarkInk: "#FF7B72"},
		"warning":      {Bar: "#BF8700", Bg: "#FFF8C5", Border: "#FAE17D", Ink: "#7D4E00", DarkBg: "#362A0A", DarkBorder: "#7D4E00", DarkInk: "#E3B341"},
		"resolved":     {Bar: "#1A7F37", Bg: "#DAFBE1", Border: "#ACEEBB", Ink: "#116329", DarkBg: "#0F2D19", DarkBorder: "#196C2E", DarkInk: "#3FB950"},
		"verification": {Bar: "#8250DF", Bg: "#FBEFFF", Border: "#E8D4FF", Ink: "#6639BA", DarkBg: "#271842", DarkBorder: "#5A32A3", DarkInk: "#D2A8FF"},
		"notice":       {Bar: "#0969DA", Bg: "#DDF4FF", Border: "#B6E3FF", Ink: "#0550AE", DarkBg: "#0D2542", DarkBorder: "#1158C7", DarkInk: "#58A6FF"},
	})
	return t
}

func morandiTheme() Theme {
	t := baseTheme()
	t.Kinds, t.Accents = kindStyles(map[string]KindStyle{
		"critical":     {Bar: "#C94A4A", Bg: "#FDF3F3", Border: "#F1D2D2", Ink: "#8F2D2D", DarkBg: "#331A1A", DarkBorder: "#6E2E2E", DarkInk: "#E69999"},
		"warning":      {Bar: "#C78A3B", Bg: "#FCF7EE", Border: "#EEDBB8", Ink: "#8A5B1F", DarkBg: "#322614", DarkBorder: "#694A1E", DarkInk: "#E3BC7E"},
		"resolved":     {Bar: "#3E8E63", Bg: "#F2F9F5", Border: "#C6E3D2", Ink: "#276142", DarkBg: "#162B20", DarkBorder: "#295C41", DarkInk: "#8AC9A6"},
		"verification": {Bar: "#6B66C2", Bg: "#F4F3FC", Border: "#D8D6F3", Ink: "#474391", DarkBg: "#1F1D3A", DarkBorder: "#423F80", DarkInk: "#B3AFE8"},
		"notice":       {Bar: "#4E7FA8", Bg: "#F2F7FB", Border: "#CBE0F0", Ink: "#31587A", DarkBg: "#172533", DarkBorder: "#2E5270", DarkInk: "#92BCDD"},
	})
	return t
}

func opsTheme() Theme {
	t := baseTheme()
	t.Kinds, t.Accents = kindStyles(map[string]KindStyle{
		"critical":     {Bar: "#EF4444", Bg: "#FEF2F2", Border: "#FCA5A5", Ink: "#B91C1C", DarkBg: "#3F1215", DarkBorder: "#991B1B", DarkInk: "#F87171"},
		"warning":      {Bar: "#F97316", Bg: "#FFF7ED", Border: "#FDBA74", Ink: "#C2410C", DarkBg: "#3B1D0B", DarkBorder: "#9A3412", DarkInk: "#FB923C"},
		"resolved":     {Bar: "#22C55E", Bg: "#F0FDF4", Border: "#86EFAC", Ink: "#15803D", DarkBg: "#0D2E1A", DarkBorder: "#166534", DarkInk: "#4ADE80"},
		"verification": {Bar: "#8B5CF6", Bg: "#F5F3FF", Border: "#C4B5FD", Ink: "#6D28D9", DarkBg: "#261647", DarkBorder: "#5B21B6", DarkInk: "#A78BFA"},
		"notice":       {Bar: "#0284C7", Bg: "#F0F9FF", Border: "#7DD3FC", Ink: "#0369A1", DarkBg: "#0B293D", DarkBorder: "#075985", DarkInk: "#38BDF8"},
	})
	return t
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
	t.Kinds, t.Accents = kindStyles(map[string]KindStyle{
		"critical":     {Bar: "#B91C1C", Bg: "#FEF2F2", Border: "#FECACA", Ink: "#991B1B", DarkBg: "#3B1518", DarkBorder: "#7F1D1D", DarkInk: "#FCA5A5"},
		"warning":      {Bar: "#B45309", Bg: "#FFFBEB", Border: "#FDE68A", Ink: "#92400E", DarkBg: "#3A280E", DarkBorder: "#78350F", DarkInk: "#FCD34D"},
		"resolved":     {Bar: "#15803D", Bg: "#F0FDF4", Border: "#BBF7D0", Ink: "#166534", DarkBg: "#112D1D", DarkBorder: "#14532D", DarkInk: "#86EFAC"},
		"verification": {Bar: "#1D4ED8", Bg: "#EEF2FF", Border: "#C7D2FE", Ink: "#3730A3", DarkBg: "#1E1B4B", DarkBorder: "#3730A3", DarkInk: "#A5B4FC"},
		"notice":       {Bar: "#334155", Bg: "#F1F5F9", Border: "#CBD5E1", Ink: "#1E293B", DarkBg: "#172033", DarkBorder: "#334155", DarkInk: "#CBD5E1"},
	})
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
	t.Kinds, t.Accents = kindStyles(map[string]KindStyle{
		"critical":     {Bar: "#000000", Bg: "#F3F4F6", Border: "#D1D5DB", Ink: "#111827", DarkBg: "#1F2937", DarkBorder: "#4B5563", DarkInk: "#F3F4F6"},
		"warning":      {Bar: "#374151", Bg: "#F3F4F6", Border: "#D1D5DB", Ink: "#1F2937", DarkBg: "#1F2937", DarkBorder: "#4B5563", DarkInk: "#D1D5DB"},
		"resolved":     {Bar: "#4B5563", Bg: "#F3F4F6", Border: "#D1D5DB", Ink: "#374151", DarkBg: "#1F2937", DarkBorder: "#4B5563", DarkInk: "#D1D5DB"},
		"verification": {Bar: "#111827", Bg: "#F3F4F6", Border: "#D1D5DB", Ink: "#1F2937", DarkBg: "#1F2937", DarkBorder: "#4B5563", DarkInk: "#E5E7EB"},
		"notice":       {Bar: "#6B7280", Bg: "#F9FAFB", Border: "#E5E7EB", Ink: "#4B5563", DarkBg: "#1F2937", DarkBorder: "#4B5563", DarkInk: "#D1D5DB"},
	})
	return t
}

func GetTheme(name string) Theme {
	switch lower(name) {
	case "clean", "linear":
		return cleanTheme()
	case "apple":
		return appleTheme()
	case "github":
		return githubTheme()
	case "morandi":
		return morandiTheme()
	case "ops":
		return opsTheme()
	case "slate":
		return slateTheme()
	case "minimal":
		return minimalTheme()
	default:
		return cleanTheme()
	}
}
