package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	mapset "github.com/deckarep/golang-set/v2"
	"github.com/labstack/echo/v5"
	"github.com/samber/mo"
)

type authlibInjectorLinks struct {
	Homepage string `json:"homepage"`
	Register string `json:"register"`
}

type authlibInjectorMeta struct {
	ImplementationName      string               `json:"implementationName"`
	ImplementationVersion   string               `json:"implementationVersion"`
	Links                   authlibInjectorLinks `json:"links"`
	ServerName              string               `json:"serverName"`
	FeatureEnableProfileKey bool                 `json:"feature.enable_profile_key"`
	FeatureNonEmailLogin    bool                 `json:"feature.non_email_login"`
}

type authlibInjectorRoutes map[string]string

func (app *App) authlibInjectorRoutes() authlibInjectorRoutes {
	scheme := Unwrap(url.Parse(app.AuthlibInjectorURL)).Scheme + ":"
	destination := func(raw string) string {
		return strings.TrimPrefix(raw, scheme)
	}
	// Preserve texture uploads and uploadableTextures on the injector aliases.
	return authlibInjectorRoutes{
		"api.mojang.com":                  destination(app.AuthlibInjectorURL) + "/api",
		"authserver.mojang.com":           destination(app.AuthURL),
		"sessionserver.mojang.com":        destination(app.AuthlibInjectorURL) + "/sessionserver",
		"api.minecraftservices.com":       destination(app.ServicesURL),
		"discovery.minecraftservices.com": destination(app.DiscoveryURL),
	}
}

func (routes *authlibInjectorRoutes) UnmarshalJSON(data []byte) error {
	*routes = nil
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil
	}
	*routes = make(authlibInjectorRoutes, len(entries))
	for key, entry := range entries {
		var destination string
		normalized, ok := normalizeRouteKey(key)
		if ok && json.Unmarshal(entry, &destination) == nil && validRouteDestination(destination) {
			(*routes)[normalized] = destination
		}
	}
	return nil
}

var routeHosts = mapset.NewSet(
	"api.mojang.com", "authserver.mojang.com", "sessionserver.mojang.com",
	"api.minecraftservices.com", "discovery.minecraftservices.com",
	"signaling-afd.franchise.minecraft-services.net", "mcoapi.minecraft.net",
	"pc.realms.minecraft.net", "www.minecraft.net",
)

var routeKey = regexp.MustCompile(`^(?:(https?|wss?)://)?([^:/]+)(?::([1-9][0-9]{0,4}))?$`)

// normalizeRouteKey lowercases a key and adds the default port when only a scheme is given.
func normalizeRouteKey(key string) (string, bool) {
	key = strings.ToLower(key)
	match := routeKey.FindStringSubmatch(key)
	if match == nil || !routeHosts.Contains(match[2]) {
		return "", false
	}
	scheme, port := match[1], match[3]
	if port != "" {
		if n, _ := strconv.Atoi(port); n > 65535 {
			return "", false
		}
	} else if scheme != "" {
		key += ":" + routeDefaultPort(scheme)
	}
	return key, true
}

func routeDefaultPort(scheme string) string {
	if scheme == "http" || scheme == "ws" {
		return "80"
	}
	return "443"
}

var routeHostname = regexp.MustCompile(`(?i)^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.?$`)

func validRouteDestination(destination string) bool {
	if strings.HasSuffix(destination, "/") || strings.ContainsAny(destination, "?#") {
		return false
	}
	u, err := url.Parse(destination)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	// url.Parse lowercases the scheme.
	if u.String()[len(u.Scheme):] != destination[len(u.Scheme):] {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return false
		}
	}
	if strings.HasPrefix(u.Host, "[") {
		return strings.Contains(u.Hostname(), ":") && net.ParseIP(u.Hostname()) != nil
	}
	return routeHostname.MatchString(u.Hostname())
}

// base resolves the route for https://host, preferring the most specific key.
func (routes authlibInjectorRoutes) base(host, fallback string) string {
	for _, key := range []string{"https://" + host + ":443", host + ":443", host} {
		destination, ok := routes[key]
		if !ok {
			continue
		}
		if strings.HasPrefix(destination, "//") {
			scheme, _, _ := strings.Cut(fallback, ":")
			return scheme + ":" + destination
		}
		return destination
	}
	return fallback
}

type authlibInjectorResponse struct {
	ServerRoutes       authlibInjectorRoutes `json:"serverRoutes,omitempty"`
	Meta               authlibInjectorMeta   `json:"meta"`
	SignaturePublickey string                `json:"signaturePublickey"`
	SkinDomains        []string              `json:"skinDomains"`
}

func authlibInjectorSerializeKey(key *rsa.PublicKey) (string, error) {
	pubDER, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return "", err
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})
	return string(pubPEM[:]), nil
}

func AuthlibInjectorRoot(app *App) func(c *echo.Context) error {
	skinDomains := mapset.NewSet[string]()
	skinDomains.Add(app.Config.Domain)
	for _, fallbackAPIServer := range app.FallbackAPIServers {
		skinDomains = skinDomains.Union(fallbackAPIServer.SkinDomains)
	}

	signaturePublicKey, err := authlibInjectorSerializeKey(&app.PrivateKey.PublicKey)
	Check(err)

	responseBlob := Unwrap(json.Marshal(authlibInjectorResponse{
		ServerRoutes: app.authlibInjectorRoutes(),
		Meta: authlibInjectorMeta{
			ImplementationName:    "Drasl",
			ImplementationVersion: Constants.Version,
			Links: authlibInjectorLinks{
				Homepage: app.FrontEndURL,
				Register: Unwrap(url.JoinPath(app.FrontEndURL, "web/registration")),
			},
			ServerName:              app.Config.InstanceName,
			FeatureEnableProfileKey: true,
			FeatureNonEmailLogin:    true,
		},
		SignaturePublickey: signaturePublicKey,
		SkinDomains:        skinDomains.ToSlice(),
	}))

	return func(c *echo.Context) error {
		return c.JSONBlob(http.StatusOK, responseBlob)
	}
}

func (app *App) AuthlibInjectorUploadTexture(textureType string) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		caller := c.Get(CONTEXT_KEY_USER).(*User)
		playerID := c.Param("id")
		playerUUID, err := IDToUUID(playerID)
		if err != nil {
			return &YggdrasilError{Code: http.StatusBadRequest, ErrorMessage: mo.Some("Invalid UUID format")}
		}

		textureFile, err := c.FormFile("file")
		if err != nil {
			return &YggdrasilError{Code: http.StatusBadRequest, ErrorMessage: mo.Some("Missing texture file")}
		}
		textureHandle, err := textureFile.Open()
		if err != nil {
			return err
		}
		defer textureHandle.Close()
		var textureReader io.Reader = textureHandle

		var targetPlayer Player
		result := app.DB.Preload("User").First(&targetPlayer, "uuid = ?", playerUUID)
		if result.Error != nil {
			return &YggdrasilError{Code: http.StatusBadRequest, ErrorMessage: mo.Some("Player not found")}
		}

		switch textureType {
		case TextureTypeSkin:
			var model string
			switch m := c.FormValue("model"); m {
			case "slim":
				model = SkinModelSlim
			case "":
				model = SkinModelClassic
			default:
				message := fmt.Sprintf("Unknown model: %s", m)
				return &YggdrasilError{Code: http.StatusBadRequest, ErrorMessage: mo.Some(message)}
			}
			_, err = app.UpdatePlayer(
				caller,
				targetPlayer,
				nil,            // playerName
				nil,            // fallbackPlayer
				&model,         // skinModel
				&textureReader, // skinReader
				nil,            // skinURL
				false,          // deleteSkin
				nil,            // capeReader
				nil,            // capeURL
				false,          // deleteCape
			)
			if err != nil {
				return err
			}
		case TextureTypeCape:
			_, err = app.UpdatePlayer(
				caller,
				targetPlayer,
				nil,            // playerName
				nil,            // fallbackPlayer
				nil,            // skinModel
				nil,            // skinReader
				nil,            // skinURL
				false,          // deleteSkin
				&textureReader, // capeReader
				nil,            // capeURL
				false,          // deleteCape
			)
			if err != nil {
				return err
			}
		}
		return c.NoContent(http.StatusNoContent)
	}
}

func (app *App) AuthlibInjectorDeleteTexture(textureType string) func(c *echo.Context) error {
	return func(c *echo.Context) error {
		caller := c.Get(CONTEXT_KEY_USER).(*User)
		playerID := c.Param("id")
		playerUUID, err := IDToUUID(playerID)
		if err != nil {
			return &YggdrasilError{Code: http.StatusBadRequest, ErrorMessage: mo.Some("Invalid player UUID")}
		}

		var targetPlayer Player
		result := app.DB.Preload("User").First(&targetPlayer, "uuid = ?", playerUUID)
		if result.Error != nil {
			return &YggdrasilError{Code: http.StatusNotFound, ErrorMessage: mo.Some("Player not found")}
		}

		_, err = app.UpdatePlayer(
			caller,
			targetPlayer,
			nil,                            // playerName
			nil,                            // fallbackPlayer
			nil,                            // skinModel
			nil,                            // skinReader
			nil,                            // skinURL
			textureType == TextureTypeSkin, // deleteSkin
			nil,                            // capeReader
			nil,                            // capeURL
			textureType == TextureTypeCape, // deleteCape
		)
		if err != nil {
			return err
		}

		return c.NoContent(http.StatusNoContent)
	}
}
