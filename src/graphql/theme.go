package graphql

import "github.com/apimgr/qurvynex/src/common/theme"

// ThemeCSS gives the locally rendered GraphiQL surface project theme colors.
func ThemeCSS() string {
	return theme.ThemeCSSVariables() + `
body{background:var(--docs-bg);color:var(--docs-text);font-family:system-ui,sans-serif}
.graphiql-container,.graphiql-session{background:var(--docs-bg);color:var(--docs-text)}
.graphiql-container button,.graphiql-container input,.graphiql-container textarea{background:var(--docs-surface);color:var(--docs-text);border-color:var(--docs-border)}
.graphiql-container a,.graphiql-container button{color:var(--docs-primary)}
.CodeMirror,.graphiql-container pre,.graphiql-container code{background:var(--docs-bg-alt);color:var(--docs-text)}
textarea,pre{box-sizing:border-box;width:100%;max-width:100%;background:var(--docs-surface);color:var(--docs-text);padding:var(--space-3);word-break:break-word}
button,input,textarea{font:inherit;min-height:44px}`
}
