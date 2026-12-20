package swagger

import (
	"strings"
	"testing"

	"github.com/apimgr/qurvynex/src/common/theme"
)

func TestThemeCSSUsesSharedDarkAndLightPalettes(t *testing.T) {
	css := ThemeCSS()
	for _, palette := range []theme.ThemePalette{theme.ThemePaletteDark, theme.ThemePaletteLight} {
		for _, value := range []string{
			palette.Background, palette.Foreground, palette.Primary, palette.Secondary,
			palette.Accent, palette.Success, palette.Warning, palette.Error,
			palette.Info, palette.Surface, palette.SurfaceAlt, palette.Border, palette.Muted,
		} {
			if !strings.Contains(css, value) {
				t.Errorf("generated Swagger theme does not include palette value %q", value)
			}
		}
	}
	for _, selector := range []string{"html.theme-light", "html.theme-auto", ".swagger-ui .opblock"} {
		if !strings.Contains(css, selector) {
			t.Errorf("generated Swagger theme is missing %q", selector)
		}
	}
	if strings.Contains(css, "#101820") || strings.Contains(css, "#edf3f8") {
		t.Fatal("generated Swagger theme contains an independent palette")
	}
}
