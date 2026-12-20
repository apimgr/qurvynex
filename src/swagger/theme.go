package swagger

import "github.com/apimgr/qurvynex/src/common/theme"

// ThemeCSS provides local theme tokens for the Swagger page.
func ThemeCSS() string {
	return theme.ThemeCSSVariables() + `
.swagger-ui{background:var(--docs-bg);color:var(--docs-text)}
.swagger-ui .topbar{background:var(--docs-bg-alt);border-block-end:1px solid var(--docs-border)}
.swagger-ui .info .title,.swagger-ui .opblock-tag{color:var(--docs-text)}
.swagger-ui a{color:var(--docs-primary)}
.swagger-ui .scheme-container,.swagger-ui .opblock{background:var(--docs-surface);color:var(--docs-text)}
.swagger-ui input,.swagger-ui select,.swagger-ui textarea{background:var(--docs-bg);color:var(--docs-text);border:1px solid var(--docs-border)}
.swagger-ui .opblock.opblock-get{border-color:var(--docs-info)}
.swagger-ui .opblock.opblock-post{border-color:var(--docs-success)}
.swagger-ui .opblock.opblock-put{border-color:var(--docs-warning)}
.swagger-ui .opblock.opblock-delete{border-color:var(--docs-error)}
body{background:var(--docs-bg);color:var(--docs-text);font-family:system-ui,sans-serif}
a{color:var(--docs-primary)}
pre,textarea{max-width:100%;overflow:auto;word-break:break-word}`
}
