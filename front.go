package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"image"
	"image/color"
	"image/png"
	"io"
	"log"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/google/uuid"
	"github.com/jxskiss/base62"
	"github.com/labstack/echo/v5"
	"github.com/leonelquinteros/gotext"
	"github.com/samber/mo"
	"github.com/zitadel/oidc/v3/pkg/client/rp"
	"github.com/zitadel/oidc/v3/pkg/oidc"
	"golang.org/x/text/language"
	"gorm.io/gorm"
)

/*
Web front end for creating user accounts, changing passwords, skins, player names, etc.
*/

const BROWSER_TOKEN_AGE_SEC = 24 * 60 * 60
const COOKIE_PREFIX = "__Host-"
const BROWSER_TOKEN_COOKIE_NAME = COOKIE_PREFIX + "browserToken"
const SUCCESS_MESSAGE_COOKIE_NAME = COOKIE_PREFIX + "successMessage"
const WARNING_MESSAGE_COOKIE_NAME = COOKIE_PREFIX + "warningMessage"
const ERROR_MESSAGE_COOKIE_NAME = COOKIE_PREFIX + "errorMessage"
const OIDC_STATE_COOKIE_NAME = COOKIE_PREFIX + "state"
const OIDC_DATA_COOKIE_NAME = COOKIE_PREFIX + "oidcData"
const CHALLENGE_TOKEN_COOKIE_NAME = COOKIE_PREFIX + "challengeToken"

// webImportExistingPlayerServer combines a registration existing-player entry with
// display info from the matching fallback API server (Nickname, SetSkinURL).
type webImportExistingPlayerServer struct {
	Nickname                string
	SetSkinURL              string
	RequireSkinVerification bool
	RequireInvite           bool
}

type webBan struct {
	Ban
	IdentityName  *string
	DisplayTarget string `gorm:"-"`
	TargetURL     string `gorm:"-"`
	ReasonLabel   string `gorm:"-"`
}

func (b webBan) Editable() bool {
	return b.Ban.Type == BanTypeUser || b.Ban.Type == BanTypePlayer
}

type banReasonFieldsContext struct {
	T             func(string, ...any) string
	MojangReasons []MojangBanReason
	Report        bool
}

func banReasonFields(t func(string, ...any) string, report bool) banReasonFieldsContext {
	return banReasonFieldsContext{T: t, MojangReasons: MojangBanReasons, Report: report}
}

type bansContext struct {
	baseContext
	User *User
	Bans []webBan
}

// buildWebImportExistingPlayerServers builds the list of fallback servers that allow
// existing-player registration from a list of importExistingPlayerConfig
// entries.
func (app *App) buildWebImportExistingPlayerServers(entries []regImportExistingPlayerConfig) []webImportExistingPlayerServer {
	out := make([]webImportExistingPlayerServer, 0, len(entries))
	for _, reg := range entries {
		fb := app.FallbackAPIServers[reg.FallbackAPIServerNickname]
		if fb == nil {
			continue
		}
		out = append(out, webImportExistingPlayerServer{
			Nickname:                fb.Config.Nickname,
			SetSkinURL:              fb.Config.SetSkinURL,
			RequireSkinVerification: reg.RequireSkinVerification,
			RequireInvite:           reg.RequireInvite,
		})
	}
	return out
}

// buildWebImportPlayerServers builds the list of fallback servers that allow
// existing-user player import from top-level ImportExistingPlayer entries.
func (app *App) buildWebImportPlayerServers(entries []importExistingPlayerConfig) []webImportExistingPlayerServer {
	out := make([]webImportExistingPlayerServer, 0, len(entries))
	for _, imp := range entries {
		fb := app.FallbackAPIServers[imp.FallbackAPIServerNickname]
		if fb == nil {
			continue
		}
		out = append(out, webImportExistingPlayerServer{
			Nickname:                fb.Config.Nickname,
			SetSkinURL:              fb.Config.SetSkinURL,
			RequireSkinVerification: imp.RequireSkinVerification,
		})
	}
	return out
}

// oidcProviderRequiresInvite returns true if any registration path for the
// given OIDC provider requires an invite.
func oidcProviderRequiresInvite(config *RegistrationOIDCConfig) bool {
	if config.CreateNewPlayer.Allow && config.CreateNewPlayer.RequireInvite {
		return true
	}
	for _, reg := range config.ImportExistingPlayer {
		if reg.RequireInvite {
			return true
		}
	}
	return false
}

// https://echo.labstack.com/guide/templates/
type Template struct {
	Templates map[string]*template.Template
}

func NewTemplate(app *App) *Template {
	t := &Template{
		Templates: make(map[string]*template.Template),
	}

	templateDir := path.Join(app.Config.DataDirectory, "view")

	names := []string{
		"root",
		"error",
		"user",
		"player",
		"registration",
		"complete-registration",
		"challenge",
		"admin",
		"bans",
		"reports",
		"report",
	}

	funcMap := template.FuncMap{
		"render":            RenderHTML,
		"InviteURL":         app.InviteURL,
		"IsDefaultAdmin":    app.IsDefaultAdmin,
		"BanReasonFields":   banReasonFields,
		"BanDurations":      func() []banDuration { return banDurations },
		"ReportReasonLabel": ReportReasonLabel,
		"ReportStateLabel":  ReportStateLabel,
	}

	for _, name := range names {
		tmpl := Unwrap(template.New("").Funcs(funcMap).ParseFiles(
			path.Join(templateDir, "layout.tmpl"),
			path.Join(templateDir, name+".tmpl"),
			path.Join(templateDir, "ban-create.tmpl"),
			path.Join(templateDir, "header.tmpl"),
			path.Join(templateDir, "footer.tmpl"),
		))
		t.Templates[name] = tmpl
	}

	return t
}

func (t *Template) Render(c *echo.Context, w io.Writer, name string, data any) error {
	return t.Templates[name].ExecuteTemplate(w, "base", data)
}

func (app *App) authenticationReturnURL(c *echo.Context) (string, error) {
	destination := c.Request().URL.String()
	if c.Request().Method != "GET" {
		destination = getReturnURL(app, c)
	}
	returnURL, err := addDestination(app.FrontEndURL, destination)
	if err != nil {
		return "", err
	}

	return returnURL, nil
}

func (app *App) BrowserAuthentication() func(echo.HandlerFunc) echo.HandlerFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			returnURL, err := app.authenticationReturnURL(c)
			if err != nil {
				return err
			}

			cookie, err := c.Cookie(BROWSER_TOKEN_COOKIE_NAME)
			var user User
			if err != nil || cookie.Value == "" {
				c.Set(CONTEXT_KEY_MAYBE_USER, mo.None[User]())
				return next(c)
			} else {
				result := app.DB.First(&user, "browser_token = ?", cookie.Value)
				if result.Error != nil {
					if errors.Is(result.Error, gorm.ErrRecordNotFound) {
						app.setBrowserToken(c, "")
						c.Set(CONTEXT_KEY_MAYBE_USER, mo.None[User]())
						return next(c)
					}
					return err
				}
				if user.IsDisabled {
					app.setBrowserToken(c, "")
					c.Set(CONTEXT_KEY_MAYBE_USER, mo.None[User]())
					return NewWebError(returnURL, Tr("That account is disabled."))
				}
				c.Set(CONTEXT_KEY_MAYBE_USER, mo.Some(user))
				return next(c)
			}
		}
	}
}

func (app *App) BrowserRequireAuthentication() func(echo.HandlerFunc) echo.HandlerFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			if user, ok := c.Get(CONTEXT_KEY_MAYBE_USER).(mo.Option[User]).Get(); ok {
				c.Set(CONTEXT_KEY_USER, &user)
				return next(c)
			} else {
				returnURL, err := app.authenticationReturnURL(c)
				if err != nil {
					return err
				}
				return NewWebError(returnURL, Tr("You are not logged in."))
			}
		}
	}
}

func (app *App) BrowserRequireAdmin() func(echo.HandlerFunc) echo.HandlerFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			user := c.Get(CONTEXT_KEY_USER).(*User)
			if !user.IsAdmin {
				returnURL := getReturnURL(app, c)
				return NewWebError(returnURL, Tr("You are not an admin."))
			}

			return next(c)
		}
	}
}

func (app *App) GetLanguageMiddleware() func(echo.HandlerFunc) echo.HandlerFunc {
	matcher := language.NewMatcher(app.LocaleTags)
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			header := c.Request().Header.Get("Accept-Language")
			t, _, _ := language.ParseAcceptLanguage(header)
			// Use only the returned index, not the returned tag: https://github.com/golang/go/issues/24211
			_, localeTagIndex, _ := matcher.Match(t...)
			l := app.Locales[app.LocaleTags[localeTagIndex]]
			c.Set(CONTEXT_KEY_LOCALE, l)
			return next(c)
		}
	}
}

func (app *App) setMessageCookie(c *echo.Context, cookieName string, message string) {
	(*c).SetCookie(&http.Cookie{
		Name:     cookieName,
		Value:    url.QueryEscape(message),
		Path:     "/",
		SameSite: http.SameSiteLaxMode,
		HttpOnly: true,
		Secure:   true,
	})
}

func (app *App) setSuccessMessage(c *echo.Context, t Translatable) {
	l := app.getLocale(c)
	app.setMessageCookie(c, SUCCESS_MESSAGE_COOKIE_NAME, t.Translate(l))
}

// func (app *App) setWarningMessage(c *echo.Context, t Translatable) {
// 	l := app.getLocale(c)
// 	app.setMessageCookie(c, WARNING_MESSAGE_COOKIE_NAME, t.Translate(l))
// }

func (app *App) setErrorMessage(c *echo.Context, t Translatable) {
	l := app.getLocale(c)
	app.setMessageCookie(c, ERROR_MESSAGE_COOKIE_NAME, t.Translate(l))
}

func (app *App) setBrowserToken(c *echo.Context, browserToken string) {
	(*c).SetCookie(&http.Cookie{
		Name:     BROWSER_TOKEN_COOKIE_NAME,
		Value:    browserToken,
		MaxAge:   BROWSER_TOKEN_AGE_SEC,
		Path:     "/",
		SameSite: http.SameSiteLaxMode,
		HttpOnly: true,
		Secure:   true,
	})
}

type WebError struct {
	/// Wrap a UserError with a ReturnURL
	Err       *UserError
	ReturnURL string
}

func (e *WebError) Error() string {
	return e.Err.Error()
}

func NewWebError(returnURL string, t Translatable) error {
	return &WebError{
		Err:       &UserError{Translatable: t},
		ReturnURL: returnURL,
	}
}

func wrapWebError(returnURL string, err error) error {
	var userError *UserError
	if errors.As(err, &userError) {
		return &WebError{ReturnURL: returnURL, Err: userError}
	}
	return err
}

func RenderHTML(templateString string, args ...any) (template.HTML, error) {
	// If there are no args, skip parsing and return the "template" as-is
	if len(args) == 0 {
		return template.HTML(templateString), nil
	}

	t, err := template.New("").Parse(templateString)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	err = t.Execute(&buf, args)
	if err != nil {
		return "", err
	}

	return template.HTML(buf.String()), nil
}

type baseContext struct {
	App            *App
	L              *gotext.Locale
	T              func(string, ...any) string
	TN             func(string, string, int, ...any) string
	URL            string
	Route          string
	SuccessMessage string
	WarningMessage string
	ErrorMessage   string
}

func (app *App) NewBaseContext(c *echo.Context) baseContext {
	l := app.getLocale(c)
	T := l.Get
	TN := l.GetN
	return baseContext{
		App:            app,
		L:              l,
		T:              T,
		TN:             TN,
		URL:            (*c).Request().URL.RequestURI(),
		Route:          c.Path(),
		SuccessMessage: app.lastSuccessMessage(c),
		WarningMessage: app.lastWarningMessage(c),
		ErrorMessage:   app.lastErrorMessage(c),
	}
}

func (app *App) getLocale(c *echo.Context) *gotext.Locale {
	if l := (*c).Get(CONTEXT_KEY_LOCALE); l != nil {
		return (*c).Get(CONTEXT_KEY_LOCALE).(*gotext.Locale)
	} else {
		return app.DefaultLocale
	}
}

type errorContext struct {
	baseContext
	User       *User
	Message    string
	StatusCode int
}

// Set error message and redirect
func (app *App) HandleWebError(err error, c *echo.Context) error {
	var webError *WebError
	var userError *UserError
	if errors.As(err, &webError) {
		app.setErrorMessage(c, webError.Err.Translatable)
		return (*c).Redirect(http.StatusSeeOther, webError.ReturnURL)
	} else if errors.As(err, &userError) {
		returnURL := getReturnURL(app, c)
		app.setErrorMessage(c, userError.Translatable)
		return (*c).Redirect(http.StatusSeeOther, returnURL)
	}

	code := http.StatusInternalServerError
	translatable := Tr("Internal server error")
	var sc echo.HTTPStatusCoder
	if errors.As(err, &sc) {
		code = sc.StatusCode()
		var se *StatusError
		if errors.As(err, &se) {
			translatable = se.Translatable
		} else {
			translatable = httpStatusTranslatable(code)
		}
	}

	LogError(err, c)

	l := app.getLocale(c)
	safeMethods := []string{
		"GET",
		"HEAD",
		"OPTIONS",
		"TRACE",
	}
	if Contains(safeMethods, (*c).Request().Method) {
		return (*c).Render(code, "error", errorContext{
			baseContext: app.NewBaseContext(c),
			User:        nil,
			Message:     translatable.Translate(l),
			StatusCode:  code,
		})
	} else {
		returnURL := getReturnURL(app, c)
		app.setErrorMessage(c, translatable)
		return (*c).Redirect(http.StatusSeeOther, returnURL)
	}
}

// Read and clear the message cookie
func (app *App) lastMessageCookie(c *echo.Context, cookieName string) string {
	cookie, err := (*c).Cookie(cookieName)
	if err != nil || cookie.Value == "" {
		return ""
	}
	decoded, err := url.QueryUnescape(cookie.Value)
	if err != nil {
		return ""
	}
	app.setMessageCookie(c, cookieName, "")
	return decoded
}

func (app *App) lastSuccessMessage(c *echo.Context) string {
	return app.lastMessageCookie(c, SUCCESS_MESSAGE_COOKIE_NAME)
}

func (app *App) lastWarningMessage(c *echo.Context) string {
	return app.lastMessageCookie(c, WARNING_MESSAGE_COOKIE_NAME)
}

func (app *App) lastErrorMessage(c *echo.Context) string {
	return app.lastMessageCookie(c, ERROR_MESSAGE_COOKIE_NAME)
}

func getReturnURL(app *App, c *echo.Context) string {
	if (*c).FormValue("returnUrl") != "" {
		return (*c).FormValue("returnUrl")
	}
	return app.FrontEndURL
}

func newOIDCNonce() (string, error) {
	return RandomHex(32)
}

func EncodeOIDCState(state oidcState) (string, error) {
	stateBytes, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(stateBytes), nil
}

// GET /
func FrontRoot(app *App) func(c *echo.Context) error {
	type rootContext struct {
		baseContext
		User             *User
		Destination      string
		WebOIDCProviders []webOIDCProvider
	}

	return func(c *echo.Context) error {
		maybeUser := c.Get(CONTEXT_KEY_MAYBE_USER).(mo.Option[User])
		destination := c.QueryParam("destination")
		webOIDCProviders := make([]webOIDCProvider, 0, len(app.OIDCProvidersByName))
		for _, name := range app.OIDCProviderNames {
			provider := app.OIDCProvidersByName[name]
			webOIDCProviders = append(webOIDCProviders, webOIDCProvider{
				Name:          name,
				RequireInvite: oidcProviderRequiresInvite(&provider.Config),
			})
		}

		return c.Render(http.StatusOK, "root", rootContext{
			baseContext:      app.NewBaseContext(c),
			User:             maybeUser.ToPointer(),
			Destination:      destination,
			WebOIDCProviders: webOIDCProviders,
		})
	}
}

type WebManifestIcon struct {
	Src   string `json:"src"`
	Type  string `json:"type"`
	Sizes string `json:"sizes"`
}

type WebManifest struct {
	Icons []WebManifestIcon `json:"icons"`
}

func FrontWebManifest(app *App) func(c *echo.Context) error {
	iconURL := Unwrap(url.JoinPath(app.PublicURL, "icon.png"))

	manifest := WebManifest{
		Icons: []WebManifestIcon{{
			Src:   iconURL,
			Type:  "image/png",
			Sizes: "512x512",
		}},
	}
	manifestBlob := Unwrap(json.Marshal(manifest))
	return func(c *echo.Context) error {
		return c.JSONBlob(http.StatusOK, manifestBlob)
	}
}

type webOIDCProvider struct {
	Name          string
	RequireInvite bool
}

const (
	OIDCActionSignIn string = "sign-in"
	OIDCActionLink   string = "link"
)

type oidcState struct {
	Nonce       string `json:"nonce"`
	Action      string `json:"action"`
	Destination string `json:"destination,omitempty"`
	InviteCode  string `json:"inviteCode,omitempty"`
	ReturnURL   string `json:"returnUrl"`
}

// GET /registration
func FrontRegistration(app *App) func(c *echo.Context) error {
	type registrationContext struct {
		baseContext
		User                           *User
		InviteCode                     string
		WebOIDCProviders               []webOIDCProvider
		WebImportExistingPlayerServers []webImportExistingPlayerServer
	}

	return func(c *echo.Context) error {
		maybeUser := c.Get(CONTEXT_KEY_MAYBE_USER).(mo.Option[User])

		inviteCode := c.QueryParam("invite")
		webOIDCProviders := make([]webOIDCProvider, 0, len(app.OIDCProvidersByName))
		for _, name := range app.OIDCProviderNames {
			provider := app.OIDCProvidersByName[name]
			webOIDCProviders = append(webOIDCProviders, webOIDCProvider{
				Name:          name,
				RequireInvite: oidcProviderRequiresInvite(&provider.Config),
			})
		}

		webImportExistingPlayerServers := app.buildWebImportExistingPlayerServers(app.Config.RegistrationUsernamePassword.ImportExistingPlayer)

		return c.Render(http.StatusOK, "registration", registrationContext{
			baseContext:                    app.NewBaseContext(c),
			User:                           maybeUser.ToPointer(),
			InviteCode:                     inviteCode,
			WebOIDCProviders:               webOIDCProviders,
			WebImportExistingPlayerServers: webImportExistingPlayerServers,
		})
	}
}

func (app *App) getPreferredPlayerName(userInfo *oidc.UserInfo) mo.Option[string] {
	preferredPlayerName := userInfo.PreferredUsername
	if preferredPlayerName == "" {
		return mo.None[string]()
	}
	if index := strings.IndexByte(userInfo.PreferredUsername, '@'); index >= 0 {
		preferredPlayerName = userInfo.PreferredUsername[:index]
	}
	if app.ValidatePlayerName(preferredPlayerName) != nil {
		return mo.None[string]()
	}
	return mo.Some(preferredPlayerName)
}

func (app *App) getOIDCData(c *echo.Context) (*OIDCProvider, string, *oidc.UserInfo, oidc.IDTokenClaims, error) {
	cookie, err := (*c).Cookie(OIDC_DATA_COOKIE_NAME)
	if err != nil || cookie.Value == "" {
		return nil, "", nil, oidc.IDTokenClaims{}, NewUserError(Tr("Missing OIDC data cookie"))
	}

	cookieBytes, err := app.DecryptCookieValue(cookie.Value)
	if err != nil {
		return nil, "", nil, oidc.IDTokenClaims{}, NewUserError(Tr("Invalid OIDC data cookie"))
	}

	var cookieData OIDCData
	if err := json.Unmarshal(cookieBytes, &cookieData); err != nil {
		return nil, "", nil, oidc.IDTokenClaims{}, NewUserError(Tr("Invalid OIDC data cookie"))
	}

	oidcProvider, claims, err := app.ValidateIDToken(cookieData.IDToken, cookieData.Nonce)
	if err != nil {
		return nil, "", nil, oidc.IDTokenClaims{}, err
	}

	return oidcProvider, cookieData.IDToken, cookieData.UserInfo, claims, nil
}

func FrontCompleteRegistration(app *App) func(c *echo.Context) error {
	type completeRegistrationContext struct {
		baseContext
		User                           *User
		InviteCode                     string
		OIDCProvider                   *OIDCProvider
		AnyUnmigratedUsers             bool
		PreferredPlayerName            string
		WebImportExistingPlayerServers []webImportExistingPlayerServer
	}

	returnURL := Unwrap(url.JoinPath(app.FrontEndURL, "web/registration"))

	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_MAYBE_USER).(mo.Option[User])

		inviteCode := c.QueryParam("invite")

		provider, _, userInfo, _, err := app.getOIDCData(c)
		if err != nil {
			return wrapWebError(returnURL, err)
		}

		preferredPlayerName := app.getPreferredPlayerName(userInfo).OrElse("")
		if preferredPlayerName == "" && !provider.Config.AllowChoosingPlayerName {
			return NewWebError(returnURL, Tr("That %s account does not have a preferred username.", provider.Config.Name))
		}

		var anyUnmigratedUsers bool
		err = app.DB.Raw(`
			SELECT EXISTS (
				SELECT 1 from users u
				WHERE NOT EXISTS (
					SELECT 1 FROM user_oidc_identities uoi WHERE uoi.user_uuid = u.uuid
				)
			)
		`).Scan(&anyUnmigratedUsers).Error
		if err != nil {
			return err
		}

		webImportExistingPlayerServers := app.buildWebImportExistingPlayerServers(provider.Config.ImportExistingPlayer)

		return c.Render(http.StatusOK, "complete-registration", completeRegistrationContext{
			baseContext:                    app.NewBaseContext(c),
			User:                           user.ToPointer(),
			InviteCode:                     inviteCode,
			PreferredPlayerName:            preferredPlayerName,
			OIDCProvider:                   provider,
			AnyUnmigratedUsers:             anyUnmigratedUsers,
			WebImportExistingPlayerServers: webImportExistingPlayerServers,
		})
	}
}

func (app *App) FrontOIDCUnlink() func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)

		returnURL := getReturnURL(app, c)

		targetUUID := c.FormValue("userUuid")
		providerName := c.FormValue("providerName")

		if err := app.DeleteOIDCIdentity(user, targetUUID, providerName); err != nil {
			return err
		}

		app.setSuccessMessage(c, Tr("%s account unlinked.", providerName))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

func pkceCookieName(provider *OIDCProvider) string {
	return "__Host-pkce-" + base62.EncodeToString([]byte(provider.Config.Issuer))
}

// Mint a fresh OIDC state, set the state and (if applicable) PKCE cookies, and
// redirect to the provider's authorization endpoint.
func (app *App) beginOIDC(c *echo.Context, provider *OIDCProvider, action string, returnURL string) error {
	if returnURL == "" {
		returnURL = app.FrontEndURL
	}
	nonce, err := newOIDCNonce()
	if err != nil {
		return err
	}

	state := oidcState{
		Nonce:     nonce,
		Action:    action,
		ReturnURL: returnURL,
	}
	if parsed, err := url.Parse(returnURL); err == nil {
		state.Destination = parsed.Query().Get("destination")
		state.InviteCode = parsed.Query().Get("invite")
	}

	stateBase64, err := EncodeOIDCState(state)
	if err != nil {
		return err
	}

	c.SetCookie(&http.Cookie{
		Name:     OIDC_STATE_COOKIE_NAME,
		Value:    stateBase64,
		Path:     "/",
		SameSite: http.SameSiteLaxMode,
		HttpOnly: true,
		Secure:   true,
	})

	var opts []rp.AuthURLOpt
	if provider.RelyingParty.IsPKCE() {
		codeVerifier := base64.RawURLEncoding.EncodeToString([]byte(uuid.New().String()))
		if err := provider.RelyingParty.CookieHandler().SetCookie(c.Response(), pkceCookieName(provider), codeVerifier); err != nil {
			return err
		}
		codeChallenge := oidc.NewSHACodeChallenge(codeVerifier)
		opts = append(opts, rp.WithCodeChallenge(codeChallenge))
	}

	opts = append(opts, rp.AuthURLOpt(rp.WithURLParam("nonce", nonce)))

	authURL := rp.AuthURL(stateBase64, provider.RelyingParty, opts...)
	return c.Redirect(http.StatusSeeOther, authURL)
}

// GET /web/oidc-sign-in/:providerName
func FrontOIDCBeginSignIn(app *App) func(c *echo.Context) error {
	failureURL := app.FrontEndURL
	return func(c *echo.Context) error {
		providerName := c.Param("providerName")
		provider, ok := app.OIDCProvidersByName[providerName]
		if !ok {
			return NewWebError(failureURL, Tr("Unknown OIDC provider: %s", providerName))
		}
		return app.beginOIDC(c, provider, OIDCActionSignIn, c.QueryParam("returnUrl"))
	}
}

// GET /web/oidc-link/:providerName
func FrontOIDCBeginLink(app *App) func(c *echo.Context) error {
	failureURL := app.FrontEndURL
	return func(c *echo.Context) error {
		providerName := c.Param("providerName")
		provider, ok := app.OIDCProvidersByName[providerName]
		if !ok {
			return NewWebError(failureURL, Tr("Unknown OIDC provider: %s", providerName))
		}
		return app.beginOIDC(c, provider, OIDCActionLink, c.QueryParam("returnUrl"))
	}
}

func (app *App) oidcLink(c *echo.Context, oidcProvider *OIDCProvider, tokens *oidc.Tokens[*oidc.IDTokenClaims], state oidcState, maybeUser mo.Option[User]) error {

	returnURL := state.ReturnURL

	user, ok := maybeUser.Get()
	if !ok {
		return NewWebError(app.FrontEndURL, Tr("You are not logged in."))
	}

	_, claims, err := app.ValidateIDToken(tokens.IDToken, state.Nonce)
	if err != nil {
		return wrapWebError(returnURL, err)
	}

	_, err = app.CreateOIDCIdentity(&user, user.UUID, claims.Issuer, claims.Subject)
	if err != nil {
		return wrapWebError(returnURL, err)
	}

	app.setSuccessMessage(c, Tr("Successfully linked your %s account.", oidcProvider.Config.Name))

	return c.Redirect(http.StatusSeeOther, returnURL)
}

func (app *App) oidcSignIn(c *echo.Context, _ *OIDCProvider, tokens *oidc.Tokens[*oidc.IDTokenClaims], userInfo *oidc.UserInfo, state oidcState) error {
	failureURL := state.ReturnURL
	completeRegistrationURL, err := url.JoinPath(app.FrontEndURL, "web/complete-registration")
	if err != nil {
		return err
	}

	if state.InviteCode != "" {
		var err error
		completeRegistrationURL, err = SetQueryParam(completeRegistrationURL, "invite", state.InviteCode)
		if err != nil {
			return err
		}
		failureURL, err = SetQueryParam(failureURL, "invite", state.InviteCode)
		if err != nil {
			return err
		}
	}

	var claims oidc.IDTokenClaims
	_, err = oidc.ParseToken(tokens.IDToken, &claims)
	if err != nil {
		return err
	}

	var oidcIdentity UserOIDCIdentity
	result := app.DB.Preload("User").First(&oidcIdentity, "subject = ? AND issuer = ?", claims.Subject, claims.Issuer)
	if result.Error == nil {
		// User already exists, log in
		user := oidcIdentity.User

		if user.IsDisabled {
			return NewWebError(failureURL, Tr("Account is disabled."))
		}

		browserToken, err := RandomHex(32)
		if err != nil {
			return err
		}
		user.BrowserToken = MakeNullString(&browserToken)
		if err := app.DB.Save(&user).Error; err != nil {
			return err
		}
		app.setBrowserToken(c, browserToken)

		returnURL, err := url.JoinPath(app.FrontEndURL, "web/user")
		if err != nil {
			return err
		}

		if state.Destination != "" {
			returnURL = state.Destination
		}
		return c.Redirect(http.StatusSeeOther, returnURL)
	} else {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return result.Error
		}
	}

	cookieData := OIDCData{
		IDToken:  tokens.IDToken,
		UserInfo: userInfo,
		Nonce:    state.Nonce,
	}
	cookieJSON, err := json.Marshal(cookieData)
	if err != nil {
		return err
	}
	encryptedCookieValue, err := app.EncryptCookieValue(string(cookieJSON))
	if err != nil {
		return err
	}

	// User doesn't already exist, set OIDC data cookie and complete registration
	c.SetCookie(&http.Cookie{
		Name:     OIDC_DATA_COOKIE_NAME,
		Value:    encryptedCookieValue,
		Path:     "/",
		SameSite: http.SameSiteLaxMode,
		HttpOnly: true,
		Secure:   true,
	})

	return c.Redirect(http.StatusSeeOther, completeRegistrationURL)
}

// GET /oidc-callback/:providerName
func FrontOIDCCallback(app *App) func(c *echo.Context) error {
	failureURL := app.FrontEndURL

	return func(c *echo.Context) error {
		providerName := c.Param("providerName")
		oidcProvider, ok := app.OIDCProvidersByName[providerName]
		if !ok {
			return NewWebError(failureURL, Tr("Unknown OIDC provider: %s", providerName))
		}

		stateCookie, err := c.Cookie(OIDC_STATE_COOKIE_NAME)
		if err != nil {
			return NewWebError(failureURL, Tr("Missing state cookie"))
		}
		c.SetCookie(&http.Cookie{
			Name:     OIDC_STATE_COOKIE_NAME,
			Value:    "",
			Path:     "/",
			SameSite: http.SameSiteLaxMode,
			HttpOnly: true,
			Secure:   true,
		})

		stateParam := c.QueryParam("state")
		if stateCookie.Value != stateParam {
			return NewWebError(failureURL, Tr("\"state\" param doesn't match \"%s\" cookie.", OIDC_STATE_COOKIE_NAME))
		}

		stateBytes, err := base64.StdEncoding.DecodeString(stateParam)
		if err != nil {
			return NewWebError(failureURL, Tr("Invalid OIDC state cookie"))
		}

		var state oidcState
		err = json.Unmarshal(stateBytes, &state)
		if err != nil {
			return NewWebError(failureURL, Tr("Invalid OIDC state cookie"))
		}

		failureURL := state.ReturnURL
		var opts []rp.CodeExchangeOpt
		if oidcProvider.RelyingParty.IsPKCE() {
			codeVerifier, err := oidcProvider.RelyingParty.CookieHandler().CheckCookie(c.Request(), pkceCookieName(oidcProvider))
			if err != nil {
				return err
			}
			opts = append(opts, rp.WithCodeVerifier(codeVerifier))
		}
		ctx := context.WithValue(context.Background(), CONTEXT_KEY_NONCE, state.Nonce)
		tokens, err := rp.CodeExchange[*oidc.IDTokenClaims](ctx, c.FormValue("code"), oidcProvider.RelyingParty, opts...)
		if err != nil {
			log.Printf("OIDC code exchange failed with provider %s: %s", oidcProvider.Config.Name, err)
			return NewWebError(failureURL, Tr("OIDC code exchange failed."))
		}

		userInfo, err := rp.Userinfo[*oidc.UserInfo](ctx, tokens.AccessToken, tokens.Type(), tokens.IDTokenClaims.GetSubject(), oidcProvider.RelyingParty)
		if err != nil {
			log.Printf("OIDC userinfo failed with provider %s: %s", oidcProvider.Config.Name, err)
			return NewWebError(failureURL, Tr("OIDC userinfo request failed."))
		}

		switch state.Action {
		case OIDCActionSignIn:
			return app.oidcSignIn(c, oidcProvider, tokens, userInfo, state)
		case OIDCActionLink:
			maybeUser := c.Get(CONTEXT_KEY_MAYBE_USER).(mo.Option[User])
			return app.oidcLink(c, oidcProvider, tokens, state, maybeUser)
		default:
			return NewWebError(failureURL, Tr("Unknown OIDC action: %s", state.Action))
		}
	}
}

// GET /web/admin
func FrontAdmin(app *App) func(c *echo.Context) error {
	type adminContext struct {
		baseContext
		User    *User
		Users   []User
		Invites []Invite
	}

	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)
		var users []User
		result := app.DB.Find(&users)
		if result.Error != nil {
			return result.Error
		}

		var invites []Invite
		result = app.DB.Find(&invites)
		if result.Error != nil {
			return result.Error
		}

		return c.Render(http.StatusOK, "admin", adminContext{
			baseContext: app.NewBaseContext(c),
			User:        user,
			Users:       users,
			Invites:     invites,
		})
	}
}

// GET /web/admin/bans
func FrontBans(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)
		query, err := app.activeBansQuery("")
		if err != nil {
			return err
		}
		var items []webBan
		if err := query.Select("bans.*, COALESCE(users.username, players.name) AS identity_name").
			Joins("LEFT JOIN users ON bans.ban_type = ? AND users.uuid = bans.target", BanTypeUser).
			Joins("LEFT JOIN players ON bans.ban_type = ? AND players.uuid = bans.target", BanTypePlayer).
			Scan(&items).Error; err != nil {
			return err
		}
		for i := range items {
			item := &items[i]
			item.DisplayTarget = orElse(item.IdentityName, item.Target)
			if item.IdentityName != nil {
				page := "user"
				if item.Type == BanTypePlayer {
					page = "player"
				}
				item.TargetURL = app.FrontEndURL + "/web/" + page + "/" + item.Target
			}
			if item.ReasonID.Valid {
				label, known := MojangBanReasonLabel(int(item.ReasonID.Int64))
				if !known {
					label = Tr("Custom reason").MsgID
				}
				item.ReasonLabel = label
			}
		}
		return c.Render(http.StatusOK, "bans", bansContext{baseContext: app.NewBaseContext(c), User: user, Bans: items})
	}
}

func webBanReason(c *echo.Context) (*int, *string, error) {
	reasonChoice := c.FormValue("reasonChoice")
	message := c.FormValue("reasonMessage")
	if reasonChoice == "custom" {
		customID := strings.TrimSpace(c.FormValue("customReasonId"))
		if customID == "" {
			return nil, &message, nil
		}
		id, err := strconv.Atoi(customID)
		if err != nil {
			return nil, nil, NewUserError(Tr("Custom reason ID must be an integer."))
		}
		return &id, &message, nil
	}
	id, err := strconv.Atoi(reasonChoice)
	if err != nil {
		return nil, nil, NewUserError(Tr("Select a ban reason."))
	}
	return &id, nilIfEmpty(message), nil
}

type banDuration struct {
	Value string
	Label string
	Span  time.Duration
}

var banDurations = []banDuration{
	{"1h", Tr("1 hour").MsgID, time.Hour},
	{"6h", Tr("6 hours").MsgID, 6 * time.Hour},
	{"1d", Tr("1 day").MsgID, 24 * time.Hour},
	{"3d", Tr("3 days").MsgID, 3 * 24 * time.Hour},
	{"1w", Tr("1 week").MsgID, 7 * 24 * time.Hour},
	{"2w", Tr("2 weeks").MsgID, 14 * 24 * time.Hour},
	{"1mo", Tr("1 month").MsgID, 30 * 24 * time.Hour},
	{"3mo", Tr("3 months").MsgID, 90 * 24 * time.Hour},
	{"6mo", Tr("6 months").MsgID, 180 * 24 * time.Hour},
	{"1y", Tr("1 year").MsgID, 365 * 24 * time.Hour},
}

func webBanExpiration(c *echo.Context, allowKeep bool) (*sql.NullTime, error) {
	duration := c.FormValue("duration")
	if allowKeep && (duration == "" || duration == "keep") {
		return nil, nil
	}
	if duration == "permanent" {
		return &sql.NullTime{}, nil
	}
	for _, option := range banDurations {
		if duration == option.Value {
			return &sql.NullTime{Time: time.Now().Add(option.Span), Valid: true}, nil
		}
	}
	if duration == "custom" {
		expiresAt, err := time.ParseInLocation("2006-01-02T15:04", c.FormValue("durationCustom"), time.Local)
		if err != nil || !expiresAt.After(time.Now()) {
			return nil, NewBadRequestUserError(Tr("The custom expiration must be a future date and time."))
		}
		return &sql.NullTime{Time: expiresAt, Valid: true}, nil
	}
	return nil, NewBadRequestUserError(Tr("Invalid ban duration."))
}

func webNewBanExpiration(c *echo.Context) (*time.Time, error) {
	expiration, err := webBanExpiration(c, false)
	if err != nil || !expiration.Valid {
		return nil, err
	}
	return &expiration.Time, nil
}

func webIdentityBanType(app *App, target string) (BanType, string, error) {
	targetUUID, err := ParseUUID(target)
	if err != nil {
		return "", "", NewBadRequestUserError(Tr("Invalid ban target UUID."))
	}
	var userExists, playerExists bool
	if err := app.DB.Raw("SELECT EXISTS(SELECT 1 FROM users WHERE uuid = ?), EXISTS(SELECT 1 FROM players WHERE uuid = ?)", targetUUID, targetUUID).
		Row().Scan(&userExists, &playerExists); err != nil {
		return "", "", err
	}
	switch {
	case userExists && playerExists:
		return "", "", NewBadRequestUserError(Tr("That UUID belongs to both a user and a player."))
	case userExists:
		return BanTypeUser, targetUUID, nil
	case playerExists:
		return BanTypePlayer, targetUUID, nil
	default:
		return "", "", NewBadRequestUserError(Tr("No local user or player has that UUID."))
	}
}

// POST /web/admin/bans/create
func FrontCreateBan(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		returnURL := getReturnURL(app, c)
		category := strings.ToUpper(c.FormValue("category"))
		target := c.FormValue("target")

		var banType BanType
		var reasonID *int
		var reasonMessage *string
		var expiresAt *time.Time

		switch category {
		case "IDENTITY":
			var err error
			banType, target, err = webIdentityBanType(app, target)
			if err != nil {
				return wrapWebError(returnURL, err)
			}
			reasonID, reasonMessage, err = webBanReason(c)
			if err != nil {
				return wrapWebError(returnURL, err)
			}
			expiresAt, err = webNewBanExpiration(c)
			if err != nil {
				return wrapWebError(returnURL, err)
			}
		case string(BanTypeName), string(BanTypeSkin), string(BanTypeCape):
			banType = BanType(category)
		default:
			return NewWebError(returnURL, Tr("Invalid ban category."))
		}

		if _, err := app.CreateBan(banType, target, reasonID, reasonMessage, expiresAt); err != nil {
			return wrapWebError(returnURL, err)
		}

		app.setSuccessMessage(c, Tr("Ban created."))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/admin/bans/update
func FrontUpdateBan(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		returnURL := getReturnURL(app, c)
		ban, err := app.findBanByID(c.FormValue("banId"))
		if err != nil {
			return wrapWebError(returnURL, err)
		}

		var reasonMessage *string
		var expiresAt *sql.NullTime
		if ban.Type == BanTypeUser || ban.Type == BanTypePlayer {
			message := c.FormValue("reasonMessage")
			reasonMessage = &message
			expiresAt, err = webBanExpiration(c, true)
			if err != nil {
				return wrapWebError(returnURL, err)
			}
		}
		if _, err := app.UpdateBan(ban, nil, reasonMessage, expiresAt); err != nil {
			return wrapWebError(returnURL, err)
		}

		app.setSuccessMessage(c, Tr("Ban updated."))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/admin/bans/delete
func FrontDeleteBan(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		returnURL := getReturnURL(app, c)
		ban, err := app.findBanByID(c.FormValue("banId"))
		if err != nil {
			return wrapWebError(returnURL, err)
		}
		if err := app.DB.Delete(ban).Error; err != nil {
			return err
		}
		app.setSuccessMessage(c, Tr("Ban removed."))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/admin/delete-invite
func FrontDeleteInvite(app *App) func(c *echo.Context) error {
	returnURL := Unwrap(url.JoinPath(app.FrontEndURL, "web/admin"))

	return func(c *echo.Context) error {
		inviteCode := c.FormValue("inviteCode")

		var invite Invite
		result := app.DB.Where("code = ?", inviteCode).Delete(&invite)
		if result.Error != nil {
			return result.Error
		}

		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/admin/update-users
func FrontUpdateUsers(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)

		returnURL := getReturnURL(app, c)

		var users []User
		result := app.DB.Find(&users)
		if result.Error != nil {
			return result.Error
		}

		tx := app.DB.Begin()
		defer tx.Rollback()

		anyEnabledAdmins := false
		for _, targetUser := range users {
			shouldBeAdmin := c.FormValue("admin-"+targetUser.UUID) == "on"
			if app.IsDefaultAdmin(&targetUser) {
				shouldBeAdmin = true
			}

			shouldBeDisabled := c.FormValue("disabled-"+targetUser.UUID) == "on"
			if shouldBeAdmin && !shouldBeDisabled {
				anyEnabledAdmins = true
			}
			chatMode := targetUser.ChatMode
			if submittedChatMode := c.FormValue("chat-mode-" + targetUser.UUID); submittedChatMode != "" {
				chatMode = ChatMode(submittedChatMode)
			}
			if !IsValidChatMode(chatMode) {
				return NewWebError(returnURL, Tr("Invalid chat mode."))
			}

			maxPlayerCountString := c.FormValue("max-player-count-" + targetUser.UUID)
			maxPlayerCount := targetUser.MaxPlayerCount
			if maxPlayerCountString == "" {
				maxPlayerCount = app.Constants.MaxPlayerCountUseDefault
			} else {
				var err error
				maxPlayerCount, err = strconv.Atoi(maxPlayerCountString)
				if err != nil {
					return NewWebError(returnURL, Tr("Max player count must be an integer."))
				}
			}

			if targetUser.IsAdmin != shouldBeAdmin || targetUser.IsDisabled != shouldBeDisabled || targetUser.ChatMode != chatMode || targetUser.MaxPlayerCount != maxPlayerCount {
				_, err := app.UpdateUser(
					tx,
					user,       // caller
					targetUser, // user
					nil,
					&shouldBeAdmin,    // isAdmin
					&shouldBeDisabled, // isDisabled
					&chatMode,
					false,
					false,
					nil,
					&maxPlayerCount,
				)
				if err != nil {
					return wrapWebError(returnURL, err)
				}
			}
		}

		if !anyEnabledAdmins {
			return NewWebError(returnURL, Tr("There must be at least one enabled admin account."))
		}

		err := tx.Commit().Error
		if err != nil {
			return err
		}

		app.setSuccessMessage(c, Tr("Changes saved."))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/admin/new-invite
func FrontNewInvite(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		returnURL := getReturnURL(app, c)

		_, err := app.CreateInvite()
		if err != nil {
			return wrapWebError(returnURL, err)
		}

		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// GET /web/user
// GET /web/user/:uuid
func FrontUser(app *App) func(c *echo.Context) error {
	type playerRow struct {
		*Player
		SkinURL string
	}
	type userContext struct {
		baseContext
		User                    *User
		TargetUser              *User
		PlayerRows              []playerRow
		TargetUserID            string
		SkinURL                 *string
		CapeURL                 *string
		AdminView               bool
		MaxPlayerCount          int
		LinkedOIDCProviderNames []string
		UnlinkedOIDCProviders   []webOIDCProvider
		WebImportPlayerServers  []webImportExistingPlayerServer
		TargetUserBanActive     bool
		PlayerBanActive         map[string]bool
	}

	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)

		var targetUser *User
		targetUUID := c.Param("uuid")
		adminView := false
		if targetUUID == "" || targetUUID == user.UUID {
			var targetUserStruct User
			result := app.DB.First(&targetUserStruct, "uuid = ?", user.UUID)
			if result.Error != nil {
				return result.Error
			}
			targetUser = &targetUserStruct
		} else {
			if !user.IsAdmin {
				return NewWebError(app.FrontEndURL, Tr("You are not an admin."))
			}
			adminView = true
			var targetUserStruct User
			result := app.DB.First(&targetUserStruct, "uuid = ?", targetUUID)
			if result.Error != nil {
				returnURL, err := url.JoinPath(app.FrontEndURL, "web/admin")
				if err != nil {
					return err
				}
				return NewWebError(returnURL, Tr("User not found."))
			}
			targetUser = &targetUserStruct
		}

		maxPlayerCount := app.GetMaxPlayerCount(targetUser)
		playerRows := make([]playerRow, 0, len(targetUser.Players))
		for i := range targetUser.Players {
			player := &targetUser.Players[i]
			preview, err := app.GetPlayerPreviewLinks(player)
			if err != nil {
				return err
			}
			playerRows = append(playerRows, playerRow{Player: player, SkinURL: preview.SkinURL})
		}

		linkedOIDCProviderNames := mapset.NewSet[string]()
		unlinkedOIDCProviders := make([]webOIDCProvider, 0, len(app.OIDCProvidersByName))

		if len(app.OIDCProvidersByName) > 0 {
			for _, oidcIdentity := range targetUser.OIDCIdentities {
				if oidcProvider, ok := app.OIDCProvidersByIssuer[oidcIdentity.Issuer]; ok {
					linkedOIDCProviderNames.Add(oidcProvider.Config.Name)
				}
			}

			for _, name := range app.OIDCProviderNames {
				if !linkedOIDCProviderNames.Contains(name) {
					unlinkedOIDCProviders = append(unlinkedOIDCProviders, webOIDCProvider{
						Name: name,
					})
				}
			}
		}

		webImportPlayerServers := app.buildWebImportPlayerServers(app.Config.ImportExistingPlayer)
		targetUserBanActive := false
		playerBanActive := make(map[string]bool, len(targetUser.Players))
		if user.IsAdmin {
			userBan, err := app.ActiveBan(BanTypeUser, targetUser.UUID)
			if err != nil {
				return err
			}
			targetUserBanActive = userBan != nil
			for _, player := range targetUser.Players {
				playerBan, err := app.ActiveBan(BanTypePlayer, player.UUID)
				if err != nil {
					return err
				}
				playerBanActive[player.UUID] = playerBan != nil
			}
		}

		return c.Render(http.StatusOK, "user", userContext{
			baseContext:             app.NewBaseContext(c),
			User:                    user,
			TargetUser:              targetUser,
			PlayerRows:              playerRows,
			AdminView:               adminView,
			LinkedOIDCProviderNames: linkedOIDCProviderNames.ToSlice(),
			UnlinkedOIDCProviders:   unlinkedOIDCProviders,
			MaxPlayerCount:          maxPlayerCount,
			WebImportPlayerServers:  webImportPlayerServers,
			TargetUserBanActive:     targetUserBanActive,
			PlayerBanActive:         playerBanActive,
		})
	}
}

const TEXTURE_CACHE_CONTROL = "private, no-cache"

// textureNotModified uses the immutable texture URL as the ETag.
func textureNotModified(c *echo.Context, etag string) bool {
	c.Response().Header().Set("Cache-Control", TEXTURE_CACHE_CONTROL)
	c.Response().Header().Set("ETag", etag)
	return c.Request().Header.Get("If-None-Match") == etag
}

func (app *App) serveTexture(c *echo.Context, textureURL *string) error {
	if textureURL == nil {
		c.Response().Header().Set("Cache-Control", TEXTURE_CACHE_CONTROL)
		return c.NoContent(http.StatusNotFound)
	}

	if textureNotModified(c, strconv.Quote(*textureURL)) {
		return c.NoContent(http.StatusNotModified)
	}
	if strings.HasPrefix(*textureURL, app.TexturesURL+"/texture/") ||
		strings.HasPrefix(*textureURL, app.FrontEndURL+"/web/vanilla-skin/") {
		return c.Redirect(http.StatusTemporaryRedirect, *textureURL)
	}

	blob, err := app.getTextureBlob(*textureURL)
	if err != nil {
		return err
	}
	if blob == nil {
		return c.NoContent(http.StatusNotFound)
	}
	return c.Blob(http.StatusOK, "image/png", blob)
}

func (app *App) getTextureBlob(textureURL string) ([]byte, error) {
	res, err := MakeHTTPClient().Get(textureURL)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return nil, nil
	}

	buf, _, err := app.ReadTexture(res.Body)
	if err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const MISSING_SKIN_CHECKER_SIZE = 2

var missingSkinPNG = sync.OnceValue(func() []byte {
	teal := color.NRGBA{R: 0x00, G: 0x80, B: 0x80, A: 0xFF}
	black := color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0xFF}

	img := image.NewNRGBA(image.Rect(0, 0, 64, 64))
	for y := range 64 {
		for x := range 64 {
			c := black
			if (x/MISSING_SKIN_CHECKER_SIZE+y/MISSING_SKIN_CHECKER_SIZE)%2 == 0 {
				c = teal
			}
			img.SetNRGBA(x, y, c)
		}
	}

	var buf bytes.Buffer
	Check(png.Encode(&buf, img))
	return buf.Bytes()
})

const MISSING_SKIN_ETAG = `"missing-skin"`

func serveMissingSkin(c *echo.Context) error {
	if textureNotModified(c, MISSING_SKIN_ETAG) {
		return c.NoContent(http.StatusNotModified)
	}
	return c.Blob(http.StatusOK, "image/png", missingSkinPNG())
}

func (app *App) serveSkin(c *echo.Context, skinURL string) error {
	missingURL, err := app.MissingSkinURL()
	if err != nil {
		return err
	}
	if skinURL == missingURL {
		return serveMissingSkin(c)
	}
	return app.serveTexture(c, &skinURL)
}

func FrontMissingSkin() func(c *echo.Context) error {
	return func(c *echo.Context) error {
		return serveMissingSkin(c)
	}
}

const resolvedTextureTokenPrefix = "texture-url\x00"

func (app *App) resolvedTextureURL(textureURL string) (string, error) {
	token, err := app.AEADEncrypt([]byte(resolvedTextureTokenPrefix + textureURL))
	if err != nil {
		return "", err
	}
	return url.JoinPath(
		app.FrontEndURL,
		"web/texture/resolved",
		base64.RawURLEncoding.EncodeToString(token),
	)
}

func FrontResolvedTexture(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		token, err := base64.RawURLEncoding.DecodeString(c.Param("token"))
		if err != nil {
			return c.NoContent(http.StatusNotFound)
		}
		plaintext, err := app.AEADDecrypt(token)
		if err != nil {
			return c.NoContent(http.StatusNotFound)
		}
		textureURL, ok := strings.CutPrefix(string(plaintext), resolvedTextureTokenPrefix)
		if !ok {
			return c.NoContent(http.StatusNotFound)
		}
		return app.serveSkin(c, textureURL)
	}
}

// GET /web/texture/player/:uuid/skin
func FrontPlayerSkin(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		var player Player
		if err := app.DB.First(&player, "uuid = ?", c.Param("uuid")).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.NoContent(http.StatusNotFound)
			}
			return err
		}

		skinURL, err := app.PlayerAvatarSkinURL(&player)
		if err != nil {
			return err
		}
		return app.serveSkin(c, skinURL)
	}
}

// GET /web/texture/player/:uuid/cape
func FrontPlayerCape(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		var player Player
		if err := app.DB.First(&player, "uuid = ?", c.Param("uuid")).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.NoContent(http.StatusNotFound)
			}
			return err
		}

		capeURL, err := app.PlayerPreviewCapeURL(&player)
		if err != nil {
			return err
		}
		return app.serveTexture(c, capeURL)
	}
}

// GET /web/texture/user/:uuid/skin
func FrontUserSkin(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		var user User
		if err := app.DB.Preload("Players").First(&user, "uuid = ?", c.Param("uuid")).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.NoContent(http.StatusNotFound)
			}
			return err
		}

		skinURL, err := app.PrimaryPlayerSkinURL(&user)
		if err != nil {
			return err
		}
		if skinURL == nil {
			return serveMissingSkin(c)
		}
		return app.serveSkin(c, *skinURL)
	}
}

func FrontPlayerPreviewCSS(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		var player Player
		if err := app.DB.First(&player, "uuid = ?", c.Param("uuid")).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return c.NoContent(http.StatusNotFound)
			}
			return err
		}

		preview, err := app.GetPlayerPreview(&player)
		if err != nil {
			return err
		}

		capeURL, hasCape := preview.CapeURL.Get()
		etag := strconv.Quote(preview.SkinURL + "\n" + capeURL + "\n" + preview.Model)
		if textureNotModified(c, etag) {
			return c.NoContent(http.StatusNotModified)
		}
		skinURL, err := app.resolvedTextureURL(preview.SkinURL)
		if err != nil {
			return err
		}
		resolvedCapeURL := ""
		if hasCape {
			resolvedCapeURL, err = app.resolvedTextureURL(capeURL)
			if err != nil {
				return err
			}
		}

		var css strings.Builder
		css.WriteString("#css-skin-scene { --texture: url(")
		css.WriteString(strconv.Quote(skinURL))
		css.WriteString(");")
		if hasCape {
			css.WriteString(" --cape: url(")
			css.WriteString(strconv.Quote(resolvedCapeURL))
			css.WriteString(");")
		}
		css.WriteString(" }\n")
		if preview.Model == SkinModelSlim {
			css.WriteString("#css-skin-scene .css-skin { --skin-arm-width: 3; --skin-arm-right-x: -0.5; --skin-arm-left-x: 0.5; --skin-arm-layer-scale-x: 1.1667; }\n")
		}
		if !hasCape {
			css.WriteString("#skin-container :is(.css-skin-cape-pivot, .css-skin-elytra-pivot, .css-skin-cape-control) { display: none; }\n")
		}
		return c.Blob(http.StatusOK, "text/css; charset=utf-8", []byte(css.String()))
	}
}

// GET /web/player/:uuid
func FrontPlayer(app *App) func(c *echo.Context) error {
	type playerContext struct {
		baseContext
		User            *User
		PlayerUser      *User
		Player          *Player
		PlayerID        string
		SkinURL         *string
		CapeURL         *string
		Preview         PlayerPreviewLinks
		AdminView       bool
		ForwardSkins    bool
		PlayerBanActive bool
		NameBanActive   bool
	}

	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)

		returnURL := getReturnURL(app, c)

		playerUUID := c.Param("uuid")

		var player Player
		result := app.DB.Preload("User").First(&player, "uuid = ?", playerUUID)
		if result.Error != nil {
			if errors.Is(result.Error, gorm.ErrRecordNotFound) {
				return NewWebError(returnURL, Tr("Player not found."))
			}
			return result.Error
		}
		playerUser := player.User

		if !user.IsAdmin && (player.User.UUID != user.UUID) {
			return NewWebError(app.FrontEndURL, Tr("You don't own that player."))
		}
		adminView := playerUser.UUID != user.UUID

		skinURL, err := app.GetSkinURL(&player)
		if err != nil {
			return err
		}
		capeURL, err := app.GetCapeURL(&player)
		if err != nil {
			return err
		}

		preview, err := app.GetPlayerPreviewLinks(&player)
		if err != nil {
			return err
		}

		id, err := UUIDToID(player.UUID)
		if err != nil {
			return err
		}

		forwardSkins := false
		for _, nickname := range app.FallbackAPIServerNicknames {
			if app.FallbackAPIServers[nickname].Config.ForwardSkins {
				forwardSkins = true
				break
			}
		}

		playerBanActive := false
		nameBanActive := false
		if user.IsAdmin {
			playerBan, err := app.ActiveBan(BanTypePlayer, player.UUID)
			if err != nil {
				return err
			}
			playerBanActive = playerBan != nil
			nameBan, err := app.ActiveBan(BanTypeName, player.Name)
			if err != nil {
				return err
			}
			nameBanActive = nameBan != nil
		}

		return c.Render(http.StatusOK, "player", playerContext{
			baseContext:     app.NewBaseContext(c),
			User:            user,
			PlayerUser:      &playerUser,
			Player:          &player,
			PlayerID:        id,
			SkinURL:         skinURL,
			CapeURL:         capeURL,
			Preview:         preview,
			AdminView:       adminView,
			ForwardSkins:    forwardSkins,
			PlayerBanActive: playerBanActive,
			NameBanActive:   nameBanActive,
		})
	}
}

func nilIfEmpty(str string) *string {
	if str == "" {
		return nil
	}
	return &str
}

func getFormValue(c *echo.Context, key string) mo.Option[string] {
	// Call FormValue first to parse the form appropriately
	value := (*c).FormValue(key)
	if (*c).Request().Form.Has(key) {
		return mo.Some(value)
	}
	return mo.None[string]()
}

// POST /update-user
func FrontUpdateUser(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)

		returnURL := getReturnURL(app, c)

		targetUUID := nilIfEmpty(c.FormValue("uuid"))
		password := nilIfEmpty(c.FormValue("password"))
		resetAPIToken := c.FormValue("resetApiToken") == "on"
		resetMinecraftToken := c.FormValue("resetMinecraftToken") == "on"
		preferredLanguage := nilIfEmpty(c.FormValue("preferredLanguage"))
		maybeMaxPlayerCountString := getFormValue(c, "maxPlayerCount")

		var targetUser *User
		if targetUUID == nil || *targetUUID == user.UUID {
			targetUser = user
		} else {
			if !user.IsAdmin {
				return NewWebError(app.FrontEndURL, Tr("You are not an admin."))
			}
			var targetUserStruct User
			result := app.DB.First(&targetUserStruct, "uuid = ?", targetUUID)
			targetUser = &targetUserStruct
			if result.Error != nil {
				return NewWebError(returnURL, Tr("User not found."))
			}
		}

		maybeMaxPlayerCount := mo.None[int]()
		if maxPlayerCountString, ok := maybeMaxPlayerCountString.Get(); ok {
			if maxPlayerCountString == "" {
				maybeMaxPlayerCount = mo.Some(app.Constants.MaxPlayerCountUseDefault)
			} else {
				var err error
				maxPlayerCount, err := strconv.Atoi(maxPlayerCountString)
				if err != nil {
					return NewWebError(returnURL, Tr("Max player count must be an integer."))
				}
				maybeMaxPlayerCount = mo.Some(maxPlayerCount)
			}
		}

		_, err := app.UpdateUser(
			app.DB,
			user,        // caller
			*targetUser, // user
			password,
			nil, // isAdmin
			nil, // isDisabled
			nil, // chatMode
			resetAPIToken,
			resetMinecraftToken,
			preferredLanguage,
			maybeMaxPlayerCount.ToPointer(),
		)
		if err != nil {
			return wrapWebError(returnURL, err)
		}

		app.setSuccessMessage(c, Tr("Changes saved."))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/update-player
func FrontUpdatePlayer(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)

		returnURL := getReturnURL(app, c)

		playerUUID := c.FormValue("uuid")
		playerName := nilIfEmpty(c.FormValue("playerName"))
		fallbackPlayer := nilIfEmpty(c.FormValue("fallbackPlayer"))
		skinModel := nilIfEmpty(c.FormValue("skinModel"))
		skinURL := nilIfEmpty(c.FormValue("skinUrl"))
		deleteSkin := c.FormValue("deleteSkin") == "on"
		capeURL := nilIfEmpty(c.FormValue("capeUrl"))
		deleteCape := c.FormValue("deleteCape") == "on"

		var player Player
		result := app.DB.Preload("User").First(&player, "uuid = ?", playerUUID)
		if result.Error != nil {
			return NewWebError(returnURL, Tr("Player not found."))
		}

		// Skin
		var skinReader *io.Reader
		skinFile, skinFileErr := c.FormFile("skinFile")
		if skinFileErr == nil {
			var err error
			skinHandle, err := skinFile.Open()
			if err != nil {
				return err
			}
			defer skinHandle.Close()
			var skinFileReader io.Reader = skinHandle
			skinReader = &skinFileReader
		}

		// Cape
		var capeReader *io.Reader
		capeFile, capeFileErr := c.FormFile("capeFile")
		if capeFileErr == nil {
			var err error
			capeHandle, err := capeFile.Open()
			if err != nil {
				return err
			}
			defer capeHandle.Close()
			var capeFileReader io.Reader = capeHandle
			capeReader = &capeFileReader
		}

		_, err := app.UpdatePlayer(
			user, // caller
			player,
			playerName,
			fallbackPlayer,
			skinModel,
			skinReader,
			skinURL,
			deleteSkin,
			capeReader,
			capeURL,
			deleteCape,
		)
		if err != nil {
			return wrapWebError(returnURL, err)
		}

		app.setSuccessMessage(c, Tr("Changes saved."))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/logout
func FrontLogout(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)
		returnURL := app.FrontEndURL
		user.BrowserToken = MakeNullString(nil)
		if err := app.DB.Save(user).Error; err != nil {
			return err
		}
		app.setBrowserToken(c, "")
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

const (
	ChallengeActionRegister     string = "register"
	ChallengeActionCreatePlayer string = "create-player"
)

// GET /web/create-player-challenge
func FrontCreatePlayerChallenge(app *App) func(c *echo.Context) error {
	return frontChallenge(app, ChallengeActionCreatePlayer)
}

// GET /web/register-challenge
func FrontRegisterChallenge(app *App) func(c *echo.Context) error {
	return frontChallenge(app, ChallengeActionRegister)
}

func frontChallenge(app *App, action string) func(c *echo.Context) error {
	type challengeContext struct {
		baseContext
		User                 *User
		PlayerName           string
		FallbackAPIServer    *webImportExistingPlayerServer
		RegistrationProvider string
		SkinBase64           string
		SkinFilename         string
		ChallengeToken       string
		InviteCode           string
		UseIDToken           bool
		Action               string
		UserUUID             *string
	}

	return func(c *echo.Context) error {
		maybeUser := c.Get(CONTEXT_KEY_MAYBE_USER).(mo.Option[User])
		returnURL := getReturnURL(app, c)

		useIDToken := c.QueryParam("useIdToken") == "on"

		var playerName string
		var userUUID *string
		switch action {
		case ChallengeActionRegister:
			if useIDToken {
				provider, _, userInfo, _, err := app.getOIDCData(c)
				if err != nil {
					return wrapWebError(returnURL, err)
				}

				if provider.Config.AllowChoosingPlayerName {
					playerName = c.QueryParam("playerName")
				} else {
					if preferredPlayerName, ok := app.getPreferredPlayerName(userInfo).Get(); ok {
						playerName = preferredPlayerName
					} else {
						return NewWebError(returnURL, Tr("That %s account does not have a preferred username.", provider.Config.Name))
					}
				}
			} else {
				playerName = c.QueryParam("playerName")
			}
		case ChallengeActionCreatePlayer:
			playerName = c.QueryParam("playerName")
			userUUID = Ptr(c.QueryParam("userUuid"))
		}

		if err := app.ValidatePlayerName(playerName); err != nil {
			return NewWebError(returnURL, Tr("Invalid player name: %s", err))
		}

		inviteCode := c.QueryParam("inviteCode")
		fallbackAPIServerNickname := c.QueryParam("fallbackApiServer")
		var fallbackAPIServerConfig *webImportExistingPlayerServer
		if fallbackAPIServerNickname != "" {
			fb := app.FallbackAPIServers[fallbackAPIServerNickname]
			if fb == nil {
				return NewWebError(returnURL, Tr("Unknown fallback API server: %s", fallbackAPIServerNickname))
			}
			fallbackAPIServerConfig = &webImportExistingPlayerServer{
				Nickname:   fb.Config.Nickname,
				SetSkinURL: fb.Config.SetSkinURL,
			}
		}

		var challengeToken string
		cookie, err := c.Cookie(CHALLENGE_TOKEN_COOKIE_NAME)
		if err != nil || cookie.Value == "" {
			challengeToken, err = MakeChallengeToken()
			if err != nil {
				return err
			}
			c.SetCookie(&http.Cookie{
				Name:     CHALLENGE_TOKEN_COOKIE_NAME,
				Value:    challengeToken,
				MaxAge:   BROWSER_TOKEN_AGE_SEC,
				Path:     "/",
				SameSite: http.SameSiteLaxMode,
				HttpOnly: true,
				Secure:   true,
			})
		} else {
			challengeToken = cookie.Value
		}

		challengeSkinBytes, err := app.GetChallengeSkin(playerName, challengeToken)
		if err != nil {
			var userError *UserError
			if errors.As(err, &userError) {
				return NewWebError(returnURL, Tr("Error: %s", userError))
			}
			return err
		}
		skinBase64 := base64.StdEncoding.EncodeToString(challengeSkinBytes)

		return c.Render(http.StatusOK, "challenge", challengeContext{
			baseContext:       app.NewBaseContext(c),
			User:              maybeUser.ToPointer(),
			PlayerName:        playerName,
			FallbackAPIServer: fallbackAPIServerConfig,
			SkinBase64:        skinBase64,
			SkinFilename:      playerName + "-challenge.png",
			ChallengeToken:    challengeToken,
			InviteCode:        inviteCode,
			UseIDToken:        useIDToken,
			Action:            action,
			UserUUID:          userUUID,
		})
	}
}

// POST /web/create-player
func FrontCreatePlayer(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		caller := c.Get(CONTEXT_KEY_USER).(*User)

		userUUID := c.FormValue("userUuid")

		playerName := c.FormValue("playerName")
		chosenUUID := nilIfEmpty(c.FormValue("playerUuid"))
		var fallbackAPIServerNickname *string
		if v := nilIfEmpty(c.FormValue("fallbackApiServer")); v != nil {
			fallbackAPIServerNickname = v
		}
		challengeToken := nilIfEmpty(c.FormValue("challengeToken"))

		failureURL := getReturnURL(app, c)

		player, err := app.CreatePlayer(
			caller,
			userUUID,
			playerName,
			chosenUUID,
			fallbackAPIServerNickname,
			challengeToken,
			nil, // fallbackPlayer
			nil, // skinModel
			nil, // skinReader
			nil, // skinURL
			nil, // capeReader
			nil, // capeURL
		)
		if err != nil {
			return wrapWebError(failureURL, err)
		}

		returnURL, err := url.JoinPath(app.FrontEndURL, "web/player", player.UUID)
		if err != nil {
			return err
		}

		app.setSuccessMessage(c, Tr("Player created."))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/register
func FrontRegister(app *App) func(c *echo.Context) error {
	returnURL := Unwrap(url.JoinPath(app.FrontEndURL, "web/user"))
	return func(c *echo.Context) error {

		useIDToken := c.FormValue("useIdToken") == "on"
		honeypot := c.FormValue("email")
		chosenUUID := nilIfEmpty(c.FormValue("uuid"))
		var fallbackAPIServerNickname *string
		if v := nilIfEmpty(c.FormValue("fallbackApiServer")); v != nil {
			fallbackAPIServerNickname = v
		}
		challengeToken := nilIfEmpty(c.FormValue("challengeToken"))
		inviteCode := nilIfEmpty(c.FormValue("inviteCode"))

		failureURL := getReturnURL(app, c)
		noInviteFailureURL, err := UnsetQueryParam(failureURL, "invite")
		if err != nil {
			return err
		}

		if honeypot != "" {
			return NewWebError(failureURL, Tr("You are now covered in bee stings."))
		}

		var username string
		var playerName string
		var password mo.Option[string]
		oidcIdentitySpecs := []OIDCIdentitySpec{}
		if useIDToken {
			provider, _, userInfo, claims, err := app.getOIDCData(c)
			if err != nil {
				return wrapWebError(failureURL, err)
			}
			if userInfo.Email == "" {
				return NewWebError(failureURL, Tr("That %s account does not have an email address.", provider.Config.Name))
			}
			username = userInfo.Email

			if provider.Config.AllowChoosingPlayerName {
				playerName = c.FormValue("playerName")
			} else {
				if preferredPlayerName, ok := app.getPreferredPlayerName(userInfo).Get(); ok {
					playerName = preferredPlayerName
				} else {
					return NewWebError(failureURL, Tr("That %s account does not have a preferred username.", provider.Config.Name))
				}
			}

			oidcIdentitySpecs = []OIDCIdentitySpec{{
				Issuer:  claims.Issuer,
				Subject: claims.Subject,
			}}
		} else {
			playerName = c.FormValue("playerName")
			username = playerName
			password = mo.Some(c.FormValue("password"))
		}

		user, err := app.CreateUser(
			nil, // caller
			username,
			password.ToPointer(),
			PotentiallyInsecure[[]OIDCIdentitySpec]{Value: oidcIdentitySpecs},
			false, // isAdmin
			false, // isDisabled
			nil,   // chatMode
			inviteCode,
			nil, // preferredLanguage
			&playerName,
			chosenUUID,
			fallbackAPIServerNickname,
			challengeToken,
			nil, // fallbackPlayer
			nil, // maxPlayerCount
			nil, // skinModel
			nil, // skinReader
			nil, // skinURL
			nil, // capeReader
			nil, // capeURL
		)
		if err != nil {
			if err == InviteNotFoundError || err == InviteMissingError {
				return &WebError{ReturnURL: noInviteFailureURL, Err: err.(*UserError)}
			}

			return wrapWebError(failureURL, err)
		}

		browserToken, err := RandomHex(32)
		if err != nil {
			return err
		}
		user.BrowserToken = MakeNullString(&browserToken)
		if err := app.DB.Save(&user).Error; err != nil {
			return err
		}
		app.setBrowserToken(c, browserToken)

		if useIDToken {
			c.SetCookie(&http.Cookie{
				Name:     OIDC_DATA_COOKIE_NAME,
				Value:    "",
				Path:     "/",
				SameSite: http.SameSiteLaxMode,
				HttpOnly: true,
				Secure:   true,
			})
		}

		app.setSuccessMessage(c, Tr("Account created."))

		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

func addDestination(url_ string, destination string) (string, error) {
	if destination == "" {
		return url_, nil
	} else if url_ == destination {
		return url_, nil
	} else {
		urlStruct, err := url.Parse(url_)
		if err != nil {
			return "", err
		}
		query := urlStruct.Query()
		query.Set("destination", destination)
		urlStruct.RawQuery = query.Encode()
		return urlStruct.String(), nil
	}
}

// POST /web/oidc-migrate
func (app *App) FrontOIDCMigrate() func(c *echo.Context) error {
	return func(c *echo.Context) error {
		failureURL := getReturnURL(app, c)

		username := c.FormValue("username")
		password := c.FormValue("password")

		oidcProvider, _, _, claims, err := app.getOIDCData(c)
		if err != nil {
			return wrapWebError(failureURL, err)
		}

		user, err := app.AuthenticateUserForMigration(username, password)
		if err != nil {
			var userError *UserError
			if err == PasswordLoginNotAllowedError {
				return NewWebError(failureURL, Tr("That account is already migrated. Log in via OpenID Connect."))
			}
			if errors.As(err, &userError) {
				return &WebError{ReturnURL: failureURL, Err: userError}
			}
		}

		_, err = app.CreateOIDCIdentity(&user, user.UUID, claims.Issuer, claims.Subject)
		if err != nil {
			return wrapWebError(failureURL, err)
		}

		browserToken, err := RandomHex(32)
		if err != nil {
			return err
		}
		user.BrowserToken = MakeNullString(&browserToken)
		if err := app.DB.Save(&user).Error; err != nil {
			return err
		}
		app.setBrowserToken(c, browserToken)

		returnURL, err := url.JoinPath(app.FrontEndURL, "web/user")
		if err != nil {
			return err
		}

		app.setSuccessMessage(c, Tr("Successfully migrated account. From now on, log in with %s.", oidcProvider.Config.Name))
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/login
func FrontLogin(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		failureURL := getReturnURL(app, c)

		username := c.FormValue("username")
		password := c.FormValue("password")

		user, err := app.AuthenticateUser(username, password)
		if err != nil {
			var userError *UserError
			if err == PasswordLoginNotAllowedError {
				return NewWebError(failureURL, Tr("Password login is not allowed. Log in via OpenID Connect instead."))
			}
			if errors.As(err, &userError) {
				return &WebError{ReturnURL: failureURL, Err: userError}
			}
			return err
		}

		browserToken, err := RandomHex(32)
		if err != nil {
			return err
		}
		user.BrowserToken = MakeNullString(&browserToken)
		if err := app.DB.Save(&user).Error; err != nil {
			return err
		}
		app.setBrowserToken(c, browserToken)

		returnURL, err := url.JoinPath(app.FrontEndURL, "web/user")
		if err != nil {
			return err
		}
		destination := c.FormValue("destination")
		if destination != "" {
			returnURL = destination
		}
		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/delete-user
func FrontDeleteUser(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)

		returnURL := getReturnURL(app, c)

		var targetUser *User
		targetUUID := c.FormValue("uuid")
		if targetUUID == "" || targetUUID == user.UUID {
			targetUser = user
		} else {
			if !user.IsAdmin {
				return NewWebError(app.FrontEndURL, Tr("You are not an admin."))
			}
			var targetUserStruct User
			if err := app.DB.First(&targetUserStruct, "uuid = ?", targetUUID).Error; err != nil {
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return NewWebError(returnURL, Tr("User not found."))
				}
				return err
			}
			targetUser = &targetUserStruct
		}

		err := app.DeleteUser(user, targetUser)
		if err != nil {
			return err
		}

		if targetUser == user {
			app.setBrowserToken(c, "")
		}
		app.setSuccessMessage(c, Tr("Account deleted"))

		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}

// POST /web/delete-player
func FrontDeletePlayer(app *App) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		user := c.Get(CONTEXT_KEY_USER).(*User)
		returnURL := getReturnURL(app, c)

		playerUUID := c.FormValue("uuid")

		var player Player
		result := app.DB.Preload("User").First(&player, "uuid = ?", playerUUID)
		if result.Error != nil {
			if errors.Is(result.Error, gorm.ErrRecordNotFound) {
				return NewWebError(returnURL, Tr("Player not found."))
			}
			return result.Error
		}

		err := app.DeletePlayer(user, &player)
		if err != nil {
			return wrapWebError(returnURL, err)
		}

		app.setSuccessMessage(c, Tr("Player “%s” deleted", player.Name))

		return c.Redirect(http.StatusSeeOther, returnURL)
	}
}
