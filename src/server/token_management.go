package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/apimgr/qurvynex/src/apperr"
	"github.com/apimgr/qurvynex/src/applog"
	"github.com/apimgr/qurvynex/src/cache"
	"github.com/apimgr/qurvynex/src/config"
	"github.com/apimgr/qurvynex/src/db"
	"github.com/apimgr/qurvynex/src/security"
)

const (
	ownerTokenCookieName      = "qurvynex_owner_token_zgnygola"
	tokenViewCookieName       = "qurvynex_token_view"
	tokenPageNoticeCookieName = "qurvynex_token_page_notice"
)

type tokenCard struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Kind            string  `json:"kind"`
	Scope           string  `json:"scope"`
	TokenMasked     string  `json:"token_masked"`
	CreatedAt       string  `json:"created_at"`
	LastUsedAt      *string `json:"last_used_at"`
	ExpiresAt       *string `json:"expires_at"`
	Status          string  `json:"status"`
	OwnerToken      string  `json:"owner_token,omitempty"`
	LinkedToken     string  `json:"linked_token,omitempty"`
	Masked          string  `json:"-"`
	Created         string  `json:"-"`
	LastUsed        string  `json:"-"`
	Expires         string  `json:"-"`
	Revealed        string  `json:"-"`
	Last4           string  `json:"-"`
	Last4Available  bool    `json:"-"`
	RevealAvailable bool    `json:"-"`
	IsOperator      bool    `json:"-"`
}

func ownerTokenLookupCacheKey(tokenHash string) string {
	return cache.Key("tokens", "owner", tokenHash)
}

func (fd *frontendDeps) invalidateTokenLookup(tokenHash string) {
	if fd.tokenCache != nil && tokenHash != "" {
		fd.tokenCache.Delete(context.Background(), ownerTokenLookupCacheKey(tokenHash))
	}
}

func (fd *frontendDeps) invalidateTokenLookups(tokens []db.APIToken) {
	for i := range tokens {
		fd.invalidateTokenLookup(tokens[i].TokenHash)
	}
}

type tokenPageData struct {
	Base          PageData
	Restore       bool
	Primary       tokenCard
	Linked        []tokenCard
	Notice        string
	NoticeKind    string
	ResourceLabel string
	OwnerID       string
	ResourceCount int
}

func (fd *frontendDeps) configuredOperatorToken() string {
	if fd.operatorToken == nil {
		return ""
	}
	return fd.operatorToken()
}

func (fd *frontendDeps) tokenPageHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	owner, primary, ok := fd.webPrimaryOwner(w, r)
	data := tokenPageData{Base: fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "token_page.title"), fd.cfg.Server.Branding.Description), Restore: !ok, ResourceLabel: projectInfo.ResourceLabelPlural}
	if !requestWasHEAD(r) {
		data.Notice = fd.takeTokenPageNotice(w, r)
	}
	if data.Notice != "" {
		data.NoticeKind = "success"
	}
	viewCard := ""
	if !requestWasHEAD(r) {
		if view, cookieErr := r.Cookie(tokenViewCookieName); cookieErr == nil {
			var consumeErr error
			viewCard, consumeErr = consumeTokenViewCookie(r.Context(), fd.ld.sqlDB, fd.secretKeys, view.Value)
			if consumeErr != nil {
				sendError(w, r, apperr.Wrap(apperr.CodeServerError, consumeErr))
				return
			}
			clearTokenViewCookie(w, r, fd.resolver, "/server/preferences/tokens")
		}
	}
	if ok {
		data.OwnerID = owner.ID
		data.Primary = tokenCardFor(primary, "", fd.ld.tokenKey)
		if err := fd.ld.sqlDB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM links WHERE owner_id=?`, owner.ID).Scan(&data.ResourceCount); err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		items, err := db.ListOwnerTokens(r.Context(), fd.ld.sqlDB, owner.ID)
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		for _, item := range items {
			if item.Kind == "linked" {
				data.Linked = append(data.Linked, tokenCardFor(&item, "", fd.ld.tokenKey))
			}
		}
		if viewCard != "" {
			if viewCard == "primary" {
				if raw, err := db.RevealToken(primary, fd.ld.tokenKey); err == nil {
					data.Primary.Revealed = raw
				}
			} else if id := viewCard; id != "" {
				if token, err := db.GetTokenByPublicID(r.Context(), fd.ld.sqlDB, id); err == nil && token.OwnerID == owner.ID && token.Kind == "linked" {
					if raw, err := db.RevealToken(token, fd.ld.tokenKey); err == nil {
						for i := range data.Linked {
							if data.Linked[i].ID == id {
								data.Linked[i].Revealed = raw
								break
							}
						}
					}
				}
			}
		}
	}
	if err := renderPage(w, http.StatusOK, "tokens", data); err != nil {
		sendError(w, r, apperr.New(apperr.CodeServerError))
	}
}

func (fd *frontendDeps) tokenRestoreHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	raw := strings.TrimSpace(r.FormValue("token"))
	if security.CompareServerToken(raw, fd.configuredOperatorToken()) {
		owner, err := db.GetOwner(r.Context(), fd.ld.sqlDB, "system")
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		fd.auditToken(r, "token.restored", owner.ID, security.TokenPrefix(raw), applog.ResultSuccess)
		setOwnerTokenCookie(w, r, fd.cfg, fd.resolver, raw)
		fd.tokenRedirect(w, r, "/server/preferences/tokens#primary")
		return
	}
	tok, err := db.LookupTokenForRateLimit(r.Context(), fd.ld.sqlDB, raw)
	if err != nil || tok.Kind != "primary" {
		fd.auditToken(r, "token.restored", "", "", applog.ResultFailure)
		fd.renderTokensNotice(w, r, "token_page.restore_failed", http.StatusOK)
		return
	}
	mergeNotice := ""
	if currentOwner, _, currentOK := fd.webPrimaryOwner(w, r); currentOK && currentOwner.ID != tok.OwnerID && currentOwner.ID != "system" {
		sourceTokens, listErr := db.ListOwnerTokens(r.Context(), fd.ld.sqlDB, currentOwner.ID)
		if listErr != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, listErr))
			return
		}
		maximum := fd.cfg.Server.Tokens.MaxLinked
		if maximum <= 0 {
			maximum = 25
		}
		linksMoved, tokensMoved, prefixes, mergeErr := db.MergeOwners(r.Context(), fd.ld.sqlDB, currentOwner.ID, tok.OwnerID, maximum)
		if mergeErr != nil {
			var limitErr *db.TokenMergeLimitError
			if errors.As(mergeErr, &limitErr) {
				fd.renderTokensNoticeText(w, r, tf(r, "token_page.restore_limit", map[string]string{"active": strconv.Itoa(limitErr.Active), "maximum": strconv.Itoa(limitErr.Maximum)}), http.StatusOK)
				return
			}
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, mergeErr))
			return
		}
		fd.invalidateTokenLookups(sourceTokens)
		fd.auditTokenMerge(r, currentOwner.ID, tok.OwnerID, tok.TokenPrefix, prefixes, linksMoved, tokensMoved)
		mergeNotice = tf(r, "token_page.restore_merged", map[string]string{"count": strconv.Itoa(linksMoved), "resources": projectInfo.ResourceLabelPlural})
	} else {
		fd.auditToken(r, "token.restored", tok.OwnerID, tok.TokenPrefix, applog.ResultSuccess)
	}
	setOwnerTokenCookie(w, r, fd.cfg, fd.resolver, raw)
	if mergeNotice != "" {
		fd.setTokenPageNotice(w, r, mergeNotice)
	}
	fd.tokenRedirect(w, r, "/server/preferences/tokens#primary")
}

func (fd *frontendDeps) tokenIssueHandler(w http.ResponseWriter, r *http.Request) {
	if raw := bearerToken(r); raw != "" {
		if security.CompareServerToken(raw, fd.configuredOperatorToken()) {
			sendError(w, r, apperr.New(apperr.CodeConflict))
			return
		}
		if _, lookupErr := db.LookupTokenByRaw(r.Context(), fd.ld.sqlDB, raw, fd.ld.tokenKey); lookupErr == nil {
			sendError(w, r, apperr.New(apperr.CodeConflict))
			return
		}
	}
	if cookie, exists := ownerTokenCookie(r); exists {
		if security.CompareServerToken(cookie.Value, fd.configuredOperatorToken()) {
			sendError(w, r, apperr.New(apperr.CodeConflict))
			return
		}
		if _, lookupErr := db.LookupTokenByRaw(r.Context(), fd.ld.sqlDB, cookie.Value, fd.ld.tokenKey); lookupErr == nil {
			sendError(w, r, apperr.New(apperr.CodeConflict))
			return
		}
	}
	ownerID, err := db.CreateOwner(r.Context(), fd.ld.sqlDB)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	raw, token, err := db.CreatePrimaryToken(r.Context(), fd.ld.sqlDB, ownerID, fd.ld.tokenKey)
	if err != nil {
		_, _, cleanupErr := db.DeleteOwner(r.Context(), fd.ld.sqlDB, ownerID)
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, errors.Join(err, cleanupErr)))
		return
	}
	setOwnerTokenCookie(w, r, fd.cfg, fd.resolver, raw)
	setTokenViewCookie(w, r, fd.resolver, fd.secretKeys, "primary", "/server/preferences/tokens")
	fd.auditToken(r, "token.created", ownerID, token.TokenPrefix, applog.ResultSuccess, "issue")
	fd.tokenRedirect(w, r, "/server/preferences/tokens#primary")
}

func (fd *frontendDeps) tokenForgetHandler(w http.ResponseWriter, r *http.Request) {
	clearOwnerTokenCookie(w, r, fd.cfg, fd.resolver)
	w.Header().Set("Clear-Site-Data", `"storage"`)
	fd.tokenRedirect(w, r, "/server/preferences/tokens")
}

func (fd *frontendDeps) tokenPrimaryRevokeHandler(w http.ResponseWriter, r *http.Request) {
	owner, primary, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	if strings.HasPrefix(primary.TokenPrefix, "adm_") {
		sendError(w, r, apperr.New(apperr.CodeForbidden))
		return
	}
	if err := r.ParseForm(); err != nil {
		fd.renderTokensNotice(w, r, "token_page.confirm_failed", http.StatusBadRequest)
		return
	}
	confirmation := r.FormValue("confirm")
	if len(confirmation) != 4 || len(primary.TokenLast4) != 4 || subtle.ConstantTimeCompare([]byte(confirmation), []byte(primary.TokenLast4)) != 1 {
		fd.renderTokensNotice(w, r, "token_page.confirm_failed", http.StatusBadRequest)
		return
	}
	ownerTokens, err := db.ListOwnerTokens(r.Context(), fd.ld.sqlDB, owner.ID)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	links, tokens, err := db.DeleteOwner(r.Context(), fd.ld.sqlDB, owner.ID)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	fd.invalidateTokenLookups(ownerTokens)
	fd.auditTokenOwnerRevoked(r, owner.ID, primary.TokenPrefix, tokens, links, "web")
	clearOwnerTokenCookie(w, r, fd.cfg, fd.resolver)
	clearSiteData(w, fd.cfg, "token_revocation")
	fd.tokenRedirect(w, r, "/server/preferences/tokens")
}

func (fd *frontendDeps) tokenPrimaryRevealHandler(w http.ResponseWriter, r *http.Request) {
	owner, tok, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	if strings.HasPrefix(tok.TokenPrefix, "adm_") {
		sendError(w, r, apperr.New(apperr.CodeForbidden))
		return
	}
	_, err := db.RevealToken(tok, fd.ld.tokenKey)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	fd.auditToken(r, "token.revealed", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
	setTokenViewCookie(w, r, fd.resolver, fd.secretKeys, "primary", "/server/preferences/tokens")
	fd.tokenRedirect(w, r, "/server/preferences/tokens#primary")
}

func (fd *frontendDeps) tokenPrimaryRotateHandler(w http.ResponseWriter, r *http.Request) {
	owner, tok, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	if strings.HasPrefix(tok.TokenPrefix, "adm_") {
		sendError(w, r, apperr.New(apperr.CodeForbidden))
		return
	}
	if r.FormValue("confirm") != "rotate" {
		fd.tokenRedirect(w, r, "/server/preferences/tokens#primary")
		return
	}
	raw, next, err := db.RotateToken(r.Context(), fd.ld.sqlDB, tok.ID, owner.ID, "primary", fd.ld.tokenKey)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	fd.invalidateTokenLookup(tok.TokenHash)
	if err := fd.refreshProjectSecretKeys(r); err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	setOwnerTokenCookie(w, r, fd.cfg, fd.resolver, raw)
	fd.auditToken(r, "token.rotated", owner.ID, next.TokenPrefix, applog.ResultSuccess)
	setTokenViewCookie(w, r, fd.resolver, fd.secretKeys, "primary", "/server/preferences/tokens")
	fd.setTokenPageNotice(w, r, t(r, "token_page.primary_rotated"))
	fd.tokenRedirect(w, r, "/server/preferences/tokens#primary")
}

func (fd *frontendDeps) tokenCreateHandler(w http.ResponseWriter, r *http.Request) {
	owner, _, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	if err := r.ParseForm(); err != nil {
		fd.tokenRedirect(w, r, "/server/preferences/tokens#linked")
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	scope := r.FormValue("scope")
	if scope == "" {
		scope = "read-write"
	}
	if scope != "read" && scope != "read-write" {
		fd.renderTokensNotice(w, r, "token_page.create_failed", http.StatusOK)
		return
	}
	expiry, err := parseTokenExpiry(r.FormValue("expiry"), r.FormValue("expires_on"))
	if err != nil {
		fd.renderTokensNotice(w, r, "token_page.invalid_expiry", http.StatusOK)
		return
	}
	maximum := fd.cfg.Server.Tokens.MaxLinked
	if maximum <= 0 {
		maximum = 25
	}
	_, tok, err := db.CreateLinkedToken(r.Context(), fd.ld.sqlDB, owner.ID, name, expiry, maximum, fd.ld.tokenKey, scope)
	if err != nil {
		fd.renderTokensNotice(w, r, "token_page.create_failed", http.StatusOK)
		return
	}
	fd.auditToken(r, "token.created", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
	setTokenViewCookie(w, r, fd.resolver, fd.secretKeys, tok.PublicID, "/server/preferences/tokens")
	fd.setTokenPageNotice(w, r, t(r, "token_page.linked_created"))
	fd.tokenRedirect(w, r, "/server/preferences/tokens#token-"+tok.PublicID)
}

func (fd *frontendDeps) tokenLinkedRevealHandler(w http.ResponseWriter, r *http.Request) {
	owner, _, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	id := tokenRouteID(r)
	tok, err := db.GetTokenByPublicID(r.Context(), fd.ld.sqlDB, id)
	if err != nil || tok.OwnerID != owner.ID || tok.Kind != "linked" {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	_, err = db.RevealToken(tok, fd.ld.tokenKey)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	fd.auditToken(r, "token.revealed", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
	setTokenViewCookie(w, r, fd.resolver, fd.secretKeys, id, "/server/preferences/tokens")
	fd.tokenRedirect(w, r, "/server/preferences/tokens#token-"+id)
}

func (fd *frontendDeps) tokenLinkedRotateHandler(w http.ResponseWriter, r *http.Request) {
	owner, _, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	if r.FormValue("confirm") != "rotate" {
		fd.tokenRedirect(w, r, "/server/preferences/tokens#token-"+tokenRouteID(r))
		return
	}
	id := tokenRouteID(r)
	existing, err := db.GetTokenByPublicID(r.Context(), fd.ld.sqlDB, id)
	if err != nil || existing.OwnerID != owner.ID || existing.Kind != "linked" {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	_, tok, err := db.RotateToken(r.Context(), fd.ld.sqlDB, existing.ID, owner.ID, "linked", fd.ld.tokenKey)
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	fd.invalidateTokenLookup(existing.TokenHash)
	if err := fd.refreshProjectSecretKeys(r); err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	fd.auditToken(r, "token.rotated", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
	setTokenViewCookie(w, r, fd.resolver, fd.secretKeys, id, "/server/preferences/tokens")
	fd.setTokenPageNotice(w, r, t(r, "token_page.linked_rotated"))
	fd.tokenRedirect(w, r, "/server/preferences/tokens#token-"+id)
}

func (fd *frontendDeps) tokenLinkedUpdateHandler(w http.ResponseWriter, r *http.Request) {
	owner, _, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	if err := r.ParseForm(); err != nil {
		fd.tokenRedirect(w, r, "/server/preferences/tokens#linked")
		return
	}
	expiry, err := parseTokenExpiry(r.FormValue("expiry"), r.FormValue("expires_on"))
	if err != nil {
		fd.renderTokensNotice(w, r, "token_page.invalid_expiry", http.StatusOK)
		return
	}
	id := tokenRouteID(r)
	tok, err := db.GetTokenByPublicID(r.Context(), fd.ld.sqlDB, id)
	if err != nil || tok.OwnerID != owner.ID || tok.Kind != "linked" {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	if err := db.UpdateLinkedToken(r.Context(), fd.ld.sqlDB, owner.ID, tok.ID, r.FormValue("name"), expiry, r.FormValue("expiry") == "never"); err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	fd.setTokenPageNotice(w, r, t(r, "token_page.linked_updated"))
	fd.tokenRedirect(w, r, "/server/preferences/tokens#token-"+id)
}

func (fd *frontendDeps) tokenLinkedRevokeHandler(w http.ResponseWriter, r *http.Request) {
	owner, _, ok := fd.webPrimaryOwner(w, r)
	if !ok {
		fd.tokenRedirect(w, r, "/server/preferences/tokens")
		return
	}
	if r.FormValue("confirm") != "revoke" {
		fd.tokenRedirect(w, r, "/server/preferences/tokens#token-"+tokenRouteID(r))
		return
	}
	id := tokenRouteID(r)
	tok, err := db.GetTokenByPublicID(r.Context(), fd.ld.sqlDB, id)
	if err != nil || tok.OwnerID != owner.ID || tok.Kind != "linked" {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	if err := db.RevokeLinkedToken(r.Context(), fd.ld.sqlDB, owner.ID, tok.ID); err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	fd.invalidateTokenLookup(tok.TokenHash)
	fd.auditToken(r, "token.revoked", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
	fd.setTokenPageNotice(w, r, t(r, "token_page.linked_revoked"))
	fd.tokenRedirect(w, r, "/server/preferences/tokens#linked")
}

func (fd *frontendDeps) tokenAPISnapshotHandler(w http.ResponseWriter, r *http.Request) {
	owner, primaryToken, ok := fd.apiPrimaryOwner(w, r)
	if !ok {
		return
	}
	tokens, err := db.ListOwnerTokens(r.Context(), fd.ld.sqlDB, owner.ID)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	var primary *tokenCard
	if strings.HasPrefix(primaryToken.TokenPrefix, "adm_") {
		card := tokenCardFor(primaryToken, "", fd.ld.tokenKey)
		primary = &card
	}
	linked := make([]tokenCard, 0, len(tokens))
	for i := range tokens {
		card := tokenCardFor(&tokens[i], "", fd.ld.tokenKey)
		if tokens[i].Kind == "primary" {
			primary = &card
		} else {
			linked = append(linked, card)
		}
	}
	maximum := fd.cfg.Server.Tokens.MaxLinked
	if maximum <= 0 {
		maximum = 25
	}
	w.Header().Set("Cache-Control", "no-store")
	apperr.SendOK(w, map[string]any{"primary": primary, "linked": linked, "max_linked": maximum})
}

func (fd *frontendDeps) tokenAPICreateHandler(w http.ResponseWriter, r *http.Request) {
	owner, _, ok := fd.apiPrimaryOwner(w, r)
	if !ok {
		return
	}
	var input struct {
		Name      string `json:"name"`
		Scope     string `json:"scope"`
		Expires   string `json:"expires"`
		ExpiresOn string `json:"expires_on"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil {
		sendError(w, r, requestBodyDecodeError(err))
		return
	}
	if input.Scope == "" {
		input.Scope = "read-write"
	}
	if input.Scope != "read" && input.Scope != "read-write" {
		sendError(w, r, apperr.New(apperr.CodeValidationFailed))
		return
	}
	if input.Expires == "custom" || (input.Expires != "" && input.ExpiresOn != "") {
		sendError(w, r, apperr.New(apperr.CodeValidationFailed))
		return
	}
	expiry, err := parseTokenExpiry(input.Expires, input.ExpiresOn)
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeValidationFailed))
		return
	}
	maximum := fd.cfg.Server.Tokens.MaxLinked
	if maximum <= 0 {
		maximum = 25
	}
	raw, tok, err := db.CreateLinkedToken(r.Context(), fd.ld.sqlDB, owner.ID, input.Name, expiry, maximum, fd.ld.tokenKey, input.Scope)
	if err != nil {
		code := apperr.CodeValidationFailed
		if strings.Contains(err.Error(), "maximum") || strings.Contains(err.Error(), "already exists") {
			code = apperr.CodeConflict
		}
		sendError(w, r, apperr.New(code))
		return
	}
	fd.auditToken(r, "token.created", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
	w.Header().Set("Cache-Control", "no-store")
	card := tokenCardFor(tok, "", fd.ld.tokenKey)
	card.LinkedToken = raw
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	apperr.WriteJSON(w, apperr.APIResponse{OK: true, Data: card})
}

func (fd *frontendDeps) tokenAPIIssueHandler(w http.ResponseWriter, r *http.Request) {
	if raw := bearerToken(r); raw != "" {
		if security.CompareServerToken(raw, fd.configuredOperatorToken()) {
			sendError(w, r, apperr.New(apperr.CodeConflict))
			return
		}
		if _, err := db.LookupTokenByRaw(r.Context(), fd.ld.sqlDB, raw, fd.ld.tokenKey); err == nil {
			sendError(w, r, apperr.New(apperr.CodeConflict))
			return
		}
	}
	ownerID, err := db.CreateOwner(r.Context(), fd.ld.sqlDB)
	if err != nil {
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
		return
	}
	raw, token, err := db.CreatePrimaryToken(r.Context(), fd.ld.sqlDB, ownerID, fd.ld.tokenKey)
	if err != nil {
		_, _, cleanupErr := db.DeleteOwner(r.Context(), fd.ld.sqlDB, ownerID)
		sendError(w, r, apperr.Wrap(apperr.CodeServerError, errors.Join(err, cleanupErr)))
		return
	}
	fd.auditToken(r, "token.created", ownerID, token.TokenPrefix, applog.ResultSuccess, "issue")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	apperr.WriteJSON(w, apperr.APIResponse{OK: true, Data: map[string]any{"owner_token": raw, "token": tokenCardFor(token, "", fd.ld.tokenKey)}})
}

func (fd *frontendDeps) tokenAPIActionHandler(w http.ResponseWriter, r *http.Request) {
	owner, primaryToken, ok := fd.apiPrimaryOwner(w, r)
	if !ok {
		return
	}
	if strings.HasPrefix(primaryToken.TokenPrefix, "adm_") && (strings.HasSuffix(r.URL.Path, "/primary") || strings.Contains(r.URL.Path, "/primary/")) {
		sendError(w, r, apperr.New(apperr.CodeForbidden))
		return
	}
	if r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/primary") {
		tok, err := db.GetPrimaryToken(r.Context(), fd.ld.sqlDB, owner.ID)
		if err != nil {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		var input struct {
			Confirm string `json:"confirm"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil || len(input.Confirm) != 4 || len(tok.TokenLast4) != 4 || subtle.ConstantTimeCompare([]byte(input.Confirm), []byte(tok.TokenLast4)) != 1 {
			sendError(w, r, apperr.New(apperr.CodeValidationFailed))
			return
		}
		ownerTokens, err := db.ListOwnerTokens(r.Context(), fd.ld.sqlDB, owner.ID)
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		links, tokens, err := db.DeleteOwner(r.Context(), fd.ld.sqlDB, owner.ID)
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		fd.invalidateTokenLookups(ownerTokens)
		fd.auditTokenOwnerRevoked(r, owner.ID, tok.TokenPrefix, tokens, links, "api")
		apperr.SendOK(w, map[string]any{"tokens": tokens, "resources": links})
		return
	}
	id := tokenRouteID(r)
	if strings.HasSuffix(r.URL.Path, "/primary/reveal") || strings.HasSuffix(r.URL.Path, "/primary/rotate") {
		tok, err := db.GetPrimaryToken(r.Context(), fd.ld.sqlDB, owner.ID)
		if err != nil {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		id = tok.ID
	} else {
		tok, err := db.GetTokenByPublicID(r.Context(), fd.ld.sqlDB, id)
		if err != nil || tok.OwnerID != owner.ID {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
	}
	primaryRoute := strings.Contains(r.URL.Path, "/primary/")
	if strings.HasSuffix(r.URL.Path, "/reveal") {
		tok, err := db.GetTokenByID(r.Context(), fd.ld.sqlDB, id)
		if err != nil || tok.OwnerID != owner.ID || (!primaryRoute && tok.Kind != "linked") {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		raw, err := db.RevealToken(tok, fd.ld.tokenKey)
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		fd.auditToken(r, "token.revealed", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
		w.Header().Set("Cache-Control", "no-store")
		card := tokenCardFor(tok, "", fd.ld.tokenKey)
		if primaryRoute {
			card.OwnerToken = raw
		} else {
			card.LinkedToken = raw
		}
		apperr.SendOK(w, card)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/rotate") {
		tok, err := db.GetTokenByID(r.Context(), fd.ld.sqlDB, id)
		if err != nil || tok.OwnerID != owner.ID || (!primaryRoute && tok.Kind != "linked") {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		raw, next, err := db.RotateToken(r.Context(), fd.ld.sqlDB, id, owner.ID, tok.Kind, fd.ld.tokenKey)
		if err != nil {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		fd.invalidateTokenLookup(tok.TokenHash)
		if err := fd.refreshProjectSecretKeys(r); err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		fd.auditToken(r, "token.rotated", owner.ID, next.TokenPrefix, applog.ResultSuccess)
		w.Header().Set("Cache-Control", "no-store")
		card := tokenCardFor(next, "", fd.ld.tokenKey)
		if primaryRoute {
			card.OwnerToken = raw
		} else {
			card.LinkedToken = raw
		}
		apperr.SendOK(w, card)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/revoke") || r.Method == http.MethodDelete {
		tok, err := db.GetTokenByID(r.Context(), fd.ld.sqlDB, id)
		if err != nil || tok.OwnerID != owner.ID || tok.Kind != "linked" {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		if err := db.RevokeLinkedToken(r.Context(), fd.ld.sqlDB, owner.ID, id); err != nil {
			sendError(w, r, apperr.New(apperr.CodeNotFound))
			return
		}
		fd.invalidateTokenLookup(tok.TokenHash)
		fd.auditToken(r, "token.revoked", owner.ID, tok.TokenPrefix, applog.ResultSuccess)
		apperr.SendOK(w, map[string]string{"id": tok.PublicID, "status": "revoked"})
		return
	}
	var input struct {
		Name      string `json:"name"`
		Expires   string `json:"expires"`
		ExpiresOn string `json:"expires_on"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input); err != nil {
		sendError(w, r, requestBodyDecodeError(err))
		return
	}
	if input.Expires == "custom" || (input.Expires != "" && input.ExpiresOn != "") {
		sendError(w, r, apperr.New(apperr.CodeValidationFailed))
		return
	}
	expiry, err := parseTokenExpiry(input.Expires, input.ExpiresOn)
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeValidationFailed))
		return
	}
	current, err := db.GetTokenByID(r.Context(), fd.ld.sqlDB, id)
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	name := input.Name
	if name == "" {
		name = current.Name
	}
	if len(name) < 1 || len(name) > 64 {
		sendError(w, r, apperr.New(apperr.CodeValidationFailed))
		return
	}
	clearExpiry := input.Expires == "never"
	if input.Expires == "" && input.ExpiresOn == "" {
		expiry = current.ExpiresAt
	}
	if err := db.UpdateLinkedToken(r.Context(), fd.ld.sqlDB, owner.ID, id, name, expiry, clearExpiry); err != nil {
		code := apperr.CodeNotFound
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			code = apperr.CodeConflict
		}
		sendError(w, r, apperr.New(code))
		return
	}
	updated, err := db.GetTokenByID(r.Context(), fd.ld.sqlDB, id)
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeNotFound))
		return
	}
	apperr.SendOK(w, tokenCardFor(updated, "", fd.ld.tokenKey))
}

func (fd *frontendDeps) apiPrimaryOwner(w http.ResponseWriter, r *http.Request) (*db.Owner, *db.APIToken, bool) {
	raw := bearerToken(r)
	if raw == "" {
		sendError(w, r, apperr.New(apperr.CodeUnauthorized))
		return nil, nil, false
	}
	if security.CompareServerToken(raw, fd.configuredOperatorToken()) {
		owner, err := db.GetOwner(r.Context(), fd.ld.sqlDB, "system")
		if err != nil {
			sendError(w, r, apperr.New(apperr.CodeUnauthorized))
			return nil, nil, false
		}
		return owner, operatorPrimaryToken(raw), true
	}
	tok, err := db.LookupTokenByRaw(r.Context(), fd.ld.sqlDB, raw, fd.ld.tokenKey)
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeUnauthorized))
		return nil, nil, false
	}
	if tok.Kind != "primary" {
		sendError(w, r, apperr.New(apperr.CodeForbidden))
		return nil, nil, false
	}
	owner, err := db.GetOwner(r.Context(), fd.ld.sqlDB, tok.OwnerID)
	if err != nil {
		sendError(w, r, apperr.New(apperr.CodeUnauthorized))
		return nil, nil, false
	}
	return owner, tok, true
}

func (fd *frontendDeps) webPrimaryOwner(w http.ResponseWriter, r *http.Request) (*db.Owner, *db.APIToken, bool) {
	cookie, ok := ownerTokenCookie(r)
	if !ok {
		return nil, nil, false
	}
	authenticated := false
	defer func() {
		if fd.metrics != nil {
			status := "failed"
			if authenticated {
				status = "success"
			}
			fd.metrics.AuthAttemptsTotal.WithLabelValues("owner_token", status).Inc()
		}
	}()
	if security.CompareServerToken(cookie.Value, fd.configuredOperatorToken()) {
		owner, err := db.GetOwner(r.Context(), fd.ld.sqlDB, "system")
		if err != nil {
			if !requestWasHEAD(r) {
				clearOwnerTokenCookie(w, r, fd.cfg, fd.resolver)
			}
			return nil, nil, false
		}
		if !requestWasHEAD(r) {
			setOwnerTokenCookie(w, r, fd.cfg, fd.resolver, cookie.Value)
		}
		authenticated = true
		return owner, operatorPrimaryToken(cookie.Value), true
	}
	var tok *db.APIToken
	var err error
	if requestWasHEAD(r) {
		tok, err = db.LookupTokenForRateLimit(r.Context(), fd.ld.sqlDB, cookie.Value)
	} else {
		tok, err = db.LookupTokenByRaw(r.Context(), fd.ld.sqlDB, cookie.Value, fd.ld.tokenKey)
	}
	if err != nil || tok.Kind != "primary" {
		if !requestWasHEAD(r) {
			clearOwnerTokenCookie(w, r, fd.cfg, fd.resolver)
		}
		return nil, nil, false
	}
	owner, err := db.GetOwner(r.Context(), fd.ld.sqlDB, tok.OwnerID)
	if err != nil {
		if !requestWasHEAD(r) {
			clearOwnerTokenCookie(w, r, fd.cfg, fd.resolver)
		}
		return nil, nil, false
	}
	if !requestWasHEAD(r) {
		setOwnerTokenCookie(w, r, fd.cfg, fd.resolver, cookie.Value)
	}
	authenticated = true
	return owner, tok, true
}

func (fd *frontendDeps) renderTokensNotice(w http.ResponseWriter, r *http.Request, key string, status int) {
	fd.renderTokensNoticeText(w, r, t(r, key), status)
}

func (fd *frontendDeps) renderTokensNoticeText(w http.ResponseWriter, r *http.Request, notice string, status int) {
	owner, primary, ok := fd.webPrimaryOwner(w, r)
	data := tokenPageData{Base: fd.newPageData(r, requestCSRFToken(r, fd.cfg), t(r, "token_page.title"), fd.cfg.Server.Branding.Description), Restore: !ok, ResourceLabel: projectInfo.ResourceLabelPlural, Notice: notice, NoticeKind: "error"}
	if ok {
		data.OwnerID = owner.ID
		data.Primary = tokenCardFor(primary, "", fd.ld.tokenKey)
		if err := fd.ld.sqlDB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM links WHERE owner_id=?`, owner.ID).Scan(&data.ResourceCount); err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		items, err := db.ListOwnerTokens(r.Context(), fd.ld.sqlDB, owner.ID)
		if err != nil {
			sendError(w, r, apperr.Wrap(apperr.CodeServerError, err))
			return
		}
		for i := range items {
			if items[i].Kind == "linked" {
				data.Linked = append(data.Linked, tokenCardFor(&items[i], "", fd.ld.tokenKey))
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if err := renderPage(w, status, "tokens", data); err != nil {
		sendError(w, r, apperr.New(apperr.CodeServerError))
	}
}

func (fd *frontendDeps) setTokenPageNotice(w http.ResponseWriter, r *http.Request, notice string) {
	sealed, err := security.Seal(fd.ld.tokenKey, []byte(notice))
	if err != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: tokenPageNoticeCookieName, Value: sealed, Path: "/server/preferences/tokens", MaxAge: 60, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
}

func (fd *frontendDeps) takeTokenPageNotice(w http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie(tokenPageNoticeCookieName)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: tokenPageNoticeCookieName, Value: "", Path: "/server/preferences/tokens", MaxAge: -1, HttpOnly: true, Secure: requestIsHTTPS(r), SameSite: http.SameSiteStrictMode})
	plain, err := security.Open(fd.ld.tokenKey, cookie.Value)
	if err != nil {
		return ""
	}
	return string(plain)
}

func (fd *frontendDeps) auditTokenMerge(r *http.Request, sourceOwner, targetOwner, targetPrefix string, prefixes []string, linksMoved, tokensMoved int) {
	if fd.audit == nil {
		return
	}
	ip := ""
	if fd.resolver != nil {
		ip = fd.resolver.ResolveClientIP(r)
	}
	if err := fd.audit.Write(applog.Entry{Event: "token.merged", Category: "token", Severity: applog.SeverityInfo, Actor: applog.Actor{Type: "owner", IP: ip, UserID: sourceOwner}, Target: &applog.Target{Type: "owner", ID: targetOwner}, Details: map[string]any{"source_owner_id": sourceOwner, "target_owner_id": targetOwner, "source_token_prefixes": prefixes, "target_token_prefix": targetPrefix, "tokens_moved": tokensMoved, "resources_moved": linksMoved}, Result: applog.ResultSuccess}); err != nil && fd.accessLog != nil {
		_ = fd.accessLog.WriteLine(applog.LevelError, "audit write failed event=token.merged")
	}
}

func (fd *frontendDeps) auditTokenOwnerRevoked(r *http.Request, owner, prefix string, tokens, resources int, source string) {
	if fd.audit == nil {
		return
	}
	ip := ""
	if fd.resolver != nil {
		ip = fd.resolver.ResolveClientIP(r)
	}
	if err := fd.audit.Write(applog.Entry{Event: "token.revoked", Category: "token", Severity: applog.SeverityInfo, Actor: applog.Actor{Type: "owner", IP: ip, UserID: owner}, Target: &applog.Target{Type: "owner", ID: owner}, Details: map[string]any{"owner_id": owner, "token_prefix": prefix, "scope": "owner", "tokens_deleted": tokens, "resources_deleted": resources, "source": source}, Result: applog.ResultSuccess}); err != nil && fd.accessLog != nil {
		_ = fd.accessLog.WriteLine(applog.LevelError, "audit write failed event=token.revoked")
	}
}

func tokenCardFor(t *db.APIToken, revealed string, encryptionKey []byte) tokenCard {
	if t == nil {
		return tokenCard{}
	}
	revealAvailable := false
	revealAvailable = t.TokenEnc != "" && len(encryptionKey) == 32
	kind, scope := t.Kind, t.Scope
	if kind == "" {
		kind = "linked"
	}
	if scope == "" {
		scope = "read-write"
	}
	var lastUsed, expires *string
	if t.LastUsedAt != nil {
		value := t.LastUsedAt.UTC().Format(time.RFC3339)
		lastUsed = &value
	}
	if t.ExpiresAt != nil {
		value := t.ExpiresAt.UTC().Format(time.RFC3339)
		expires = &value
	}
	masked, created := db.MaskAPIToken(t), t.CreatedAt.UTC().Format(time.RFC3339)
	isOperator := strings.HasPrefix(t.TokenPrefix, "adm_")
	if isOperator {
		masked = "adm_••••••••••••••••••••••••" + t.TokenLast4
		revealAvailable = false
		revealed = ""
	}
	return tokenCard{ID: t.PublicID, Name: t.Name, Kind: kind, Scope: scope, TokenMasked: masked, CreatedAt: created, LastUsedAt: lastUsed, ExpiresAt: expires, Masked: masked, Created: created, LastUsed: formatOptionalTime(t.LastUsedAt), Expires: formatOptionalTime(t.ExpiresAt), Status: t.Status(), Revealed: revealed, Last4: t.TokenLast4, Last4Available: t.TokenLast4 != "", RevealAvailable: revealAvailable, IsOperator: isOperator}
}

func operatorPrimaryToken(raw string) *db.APIToken {
	last4 := raw
	if len(last4) > 4 {
		last4 = last4[len(last4)-4:]
	}
	return &db.APIToken{ID: "system", PublicID: "system", OwnerID: "system", Kind: "primary", Scope: "global", TokenPrefix: security.TokenPrefix(raw), TokenLast4: last4, CreatedAt: time.Now().UTC()}
}
func formatOptionalTime(t *time.Time) string {
	if t == nil {
		return "Never"
	}
	return t.UTC().Format(time.RFC3339)
}
func tokenRouteID(r *http.Request) string {
	return chi.URLParam(r, "token_id")
}
func bearerToken(r *http.Request) string {
	value := strings.TrimSpace(r.Header.Get("Authorization"))
	token, ok := strings.CutPrefix(value, "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(token)
}

func ownerTokenCookie(r *http.Request) (*http.Cookie, bool) {
	cookie, err := r.Cookie(ownerTokenCookieName)
	return cookie, err == nil
}

func ownerTokenCookiePresent(r *http.Request) bool {
	_, ok := ownerTokenCookie(r)
	return ok
}

func setOwnerTokenCookie(w http.ResponseWriter, r *http.Request, cfg *config.Config, resolver *ProxyResolver, raw string) {
	maxAge := cfg.Server.Tokens.CookieMaxAgeSeconds()
	secure := resolver == nil || resolver.OverlayOf(r) != OverlayI2P
	w.Header().Add("Set-Cookie", (&http.Cookie{Name: ownerTokenCookieName, Value: raw, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode}).String())
}
func clearOwnerTokenCookie(w http.ResponseWriter, r *http.Request, cfg *config.Config, resolver *ProxyResolver) {
	secure := resolver == nil || resolver.OverlayOf(r) != OverlayI2P
	w.Header().Add("Set-Cookie", (&http.Cookie{Name: ownerTokenCookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode}).String())
}

func setTokenViewCookie(w http.ResponseWriter, r *http.Request, resolver *ProxyResolver, keys *security.SecretKeyring, card, path string) {
	current, _ := keys.CookieKeys()
	if len(current) == 0 {
		return
	}
	nonceBytes := make([]byte, 24)
	if _, err := rand.Read(nonceBytes); err != nil {
		return
	}
	expires := time.Now().Add(time.Minute).Unix()
	claim := card + "." + hex.EncodeToString(nonceBytes) + "." + strconv.FormatInt(expires, 10)
	mac := hmac.New(sha256.New, current)
	_, _ = mac.Write([]byte(claim))
	value := claim + "." + hex.EncodeToString(mac.Sum(nil))
	secure := resolver == nil || resolver.OverlayOf(r) != OverlayI2P
	w.Header().Add("Set-Cookie", (&http.Cookie{Name: tokenViewCookieName, Value: value, Path: path, MaxAge: 60, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode}).String())
}

func consumeTokenViewCookie(ctx context.Context, database db.Handle, keys *security.SecretKeyring, value string) (string, error) {
	index := strings.LastIndexByte(value, '.')
	if index <= 0 {
		return "", nil
	}
	provided, err := hex.DecodeString(value[index+1:])
	if err != nil || len(provided) != sha256.Size {
		return "", nil
	}
	claim := value[:index]
	current, previous := keys.CookieKeys()
	valid := false
	for _, key := range [][]byte{current, previous} {
		if len(key) == 0 {
			continue
		}
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(claim))
		if subtle.ConstantTimeCompare(provided, mac.Sum(nil)) == 1 {
			valid = true
		}
	}
	if !valid {
		return "", nil
	}
	parts := strings.Split(claim, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return "", nil
	}
	expires, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || expires < time.Now().Unix() {
		return "", nil
	}
	consumed, err := db.ConsumeTokenViewNonce(ctx, database, parts[1], expires)
	if err != nil || !consumed {
		return "", err
	}
	return parts[0], nil
}

func verifyTokenViewCookie(keys *security.SecretKeyring, value string) string {
	index := strings.LastIndexByte(value, '.')
	if index <= 0 {
		return ""
	}
	provided, err := hex.DecodeString(value[index+1:])
	if err != nil || len(provided) != sha256.Size {
		return ""
	}
	claim := value[:index]
	current, previous := keys.CookieKeys()
	for _, key := range [][]byte{current, previous} {
		if len(key) == 0 {
			continue
		}
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write([]byte(claim))
		if subtle.ConstantTimeCompare(provided, mac.Sum(nil)) == 1 {
			parts := strings.Split(claim, ".")
			if len(parts) == 3 {
				if expires, parseErr := strconv.ParseInt(parts[2], 10, 64); parseErr == nil && expires >= time.Now().Unix() {
					return parts[0]
				}
			}
		}
	}
	return ""
}

func clearTokenViewCookie(w http.ResponseWriter, r *http.Request, resolver *ProxyResolver, path string) {
	secure := resolver == nil || resolver.OverlayOf(r) != OverlayI2P
	w.Header().Add("Set-Cookie", (&http.Cookie{Name: tokenViewCookieName, Value: "", Path: path, MaxAge: -1, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode}).String())
}

func (fd *frontendDeps) refreshProjectSecretKeys(r *http.Request) error {
	if _, _, _, err := db.EnsureCoreSecrets(r.Context(), fd.ld.sqlDB); err != nil {
		return err
	}
	read := func(name string) ([]byte, []byte, error) {
		encoded, err := db.GetSecret(r.Context(), fd.ld.sqlDB, name)
		if err != nil {
			return nil, nil, err
		}
		current, err := base64.RawStdEncoding.DecodeString(encoded)
		if err != nil || len(current) != 32 {
			return nil, nil, fmt.Errorf("invalid project secret")
		}
		previousEncoded, err := db.GetPreviousSecret(r.Context(), fd.ld.sqlDB, name, nil)
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			return nil, nil, err
		}
		var previous []byte
		if err == nil {
			previous, err = base64.RawStdEncoding.DecodeString(previousEncoded)
			if err != nil || len(previous) != 32 {
				return nil, nil, fmt.Errorf("invalid previous project secret")
			}
		}
		return current, previous, nil
	}
	return fd.secretKeys.Refresh(func() ([]byte, []byte, []byte, []byte, error) {
		cookieCurrent, cookiePrevious, err := read(db.SecretCookieSigning)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		csrfCurrent, csrfPrevious, err := read(db.SecretCSRFToken)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		return cookieCurrent, cookiePrevious, csrfCurrent, csrfPrevious, nil
	})
}
func parseTokenExpiry(value, date string) (*time.Time, error) {
	if value != "" && value != "custom" && date != "" {
		return nil, fmt.Errorf("expiry and expires_on cannot both be set")
	}
	if date != "" {
		v, err := time.Parse("2006-01-02", date)
		if err != nil {
			return nil, err
		}
		today := time.Now().UTC().Truncate(24 * time.Hour)
		if v.Before(today) {
			return nil, fmt.Errorf("expiry date is in the past")
		}
		end := v.Add(24 * time.Hour)
		return &end, nil
	}
	switch value {
	case "", "never":
		return nil, nil
	case "7d":
		v := time.Now().UTC().AddDate(0, 0, 7)
		return &v, nil
	case "30d":
		v := time.Now().UTC().AddDate(0, 0, 30)
		return &v, nil
	case "90d":
		v := time.Now().UTC().AddDate(0, 0, 90)
		return &v, nil
	case "1y":
		v := time.Now().UTC().AddDate(1, 0, 0)
		return &v, nil
	case "custom":
		return nil, fmt.Errorf("custom expiry requires expires_on")
	default:
		return nil, fmt.Errorf("invalid token expiry")
	}
}
func (fd *frontendDeps) tokenRedirect(w http.ResponseWriter, r *http.Request, target string) {
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther)
}
func (fd *frontendDeps) auditToken(r *http.Request, event, owner, prefix string, result applog.Result, source ...string) {
	if fd.audit == nil {
		return
	}
	ip := ""
	if fd.resolver != nil {
		ip = fd.resolver.ResolveClientIP(r)
	}
	actor := applog.Actor{Type: "owner", IP: ip, UserID: owner}
	raw := bearerToken(r)
	if raw == "" {
		if cookie, ok := ownerTokenCookie(r); ok {
			raw = cookie.Value
		}
	}
	if raw == "" && event == "token.restored" {
		raw = strings.TrimSpace(r.FormValue("token"))
	}
	if security.CompareServerToken(raw, fd.configuredOperatorToken()) {
		actor.Type = "operator"
		actor.UserID = ""
	} else if token, err := db.LookupTokenForRateLimit(r.Context(), fd.ld.sqlDB, raw); err == nil && token.OwnerID == "system" {
		actor.Type = "operator:" + token.TokenPrefix
		actor.UserID = "system"
	}
	details := map[string]any{"owner_id": owner, "token_prefix": prefix}
	if len(source) > 0 && source[0] != "" {
		details["source"] = source[0]
	}
	if err := fd.audit.Write(applog.Entry{Event: event, Category: "token", Severity: applog.SeverityInfo, Actor: actor, Target: &applog.Target{Type: "api_token", ID: prefix}, Details: details, Result: result}); err != nil && fd.accessLog != nil {
		_ = fd.accessLog.WriteLine(applog.LevelError, "audit write failed event="+event)
	}
}
