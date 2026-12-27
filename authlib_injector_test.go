package main

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestServerRoutes(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{"http:", "https:"} {
		const base = "//example.org:8443/drasl"
		app := App{
			AuthlibInjectorURL: scheme + base + "/authlib-injector",
			AuthURL:            scheme + base + "/auth",
			ServicesURL:        scheme + base + "/services",
			DiscoveryURL:       scheme + base + "/discovery",
		}
		assert.Equal(t, authlibInjectorRoutes{
			"api.mojang.com":                  base + "/authlib-injector/api",
			"authserver.mojang.com":           base + "/auth",
			"sessionserver.mojang.com":        base + "/authlib-injector/sessionserver",
			"api.minecraftservices.com":       base + "/services",
			"discovery.minecraftservices.com": base + "/discovery",
		}, app.authlibInjectorRoutes())

		app.ServicesURL = "http://services.example.org/api"
		if scheme == "http:" {
			app.ServicesURL = "https://services.example.org/api"
		}
		assert.Equal(t, app.ServicesURL, app.authlibInjectorRoutes()["api.minecraftservices.com"])
	}
}

func TestFallbackServerRoutes(t *testing.T) {
	t.Parallel()
	const account = "api.mojang.com"
	const session = "sessionserver.mojang.com"
	const dest = "//example.org:8443"
	var routes authlibInjectorRoutes
	for _, scheme := range []string{"http:", "https:"} {
		fallback := scheme + "//legacy.example.org/api"
		for _, prefix := range []string{"", "http:", "https:"} {
			data := Unwrap(json.Marshal(map[string]string{account: prefix + dest + "/account"}))
			assert.NoError(t, json.Unmarshal(data, &routes))
			if prefix == "" {
				prefix = scheme
			}
			assert.Equal(t, prefix+dest+"/account", routes.base(account, fallback))
			assert.Equal(t, fallback, routes.base(session, fallback))
		}
	}

	data := []byte(`{
		"api.mojang.com": "HTTPS://Example.org/Account",
		"sessionserver.mojang.com": "hTtP://example.org:8080/Session",
		"api.minecraftservices.com": 1e999
	}`)
	assert.NoError(t, json.Unmarshal(data, &routes))
	assert.Equal(t, authlibInjectorRoutes{
		account: "HTTPS://Example.org/Account",
		session: "hTtP://example.org:8080/Session",
	}, routes)

	for _, bad := range []any{
		nil, 42, false, "ftp://example.org", "http:/host", "https://host/", "wss://host",
		"//bad/", "//user@bad", "//bad:0", "//bad:65536", "//[127.0.0.1]", "//bad/a b", "//bad?q", "//bad#",
	} {
		data := Unwrap(json.Marshal(map[string]any{account: dest + "/account", session: bad}))
		assert.NoError(t, json.Unmarshal(data, &routes))
		assert.Equal(t, dest+"/account", routes[account])
		assert.Equal(t, "legacy", routes.base(session, "legacy"))
	}
}

func TestQualifiedServerRouteKeys(t *testing.T) {
	t.Parallel()
	const session = "sessionserver.mojang.com"
	var routes authlibInjectorRoutes
	data := Unwrap(json.Marshal(map[string]string{
		"HTTPS://" + session:           "//scheme.example.org",
		"ws://" + session:              "//ws.example.org",
		"wss://" + session + ":8443":   "//wss.example.org",
		"http://" + session:            "//http.example.org",
		"https://" + session + ":8080": "//other-port.example.org",
		session + ":443":               "//port.example.org",
		session:                        "//bare.example.org",
		"https://" + session + ":0443": "//invalid.example.org",
		"https://" + session + "/":     "//invalid.example.org",
		"ftp://" + session:             "//invalid.example.org",
		session + ":65536":             "//invalid.example.org",
		"example.org":                  "//invalid.example.org",
	}))
	assert.NoError(t, json.Unmarshal(data, &routes))
	assert.Equal(t, authlibInjectorRoutes{
		"https://" + session + ":443":  "//scheme.example.org",
		"ws://" + session + ":80":      "//ws.example.org",
		"wss://" + session + ":8443":   "//wss.example.org",
		"http://" + session + ":80":    "//http.example.org",
		"https://" + session + ":8080": "//other-port.example.org",
		session + ":443":               "//port.example.org",
		session:                        "//bare.example.org",
	}, routes)

	for _, want := range []string{"scheme", "port", "bare"} {
		assert.Equal(t, "https://"+want+".example.org", routes.base(session, "https://legacy"))
		for key, value := range routes {
			if value == "//"+want+".example.org" {
				delete(routes, key)
			}
		}
	}
	assert.Equal(t, "https://legacy", routes.base(session, "https://legacy"))
}

func TestFallbackRouteDiscovery(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("/entry", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/site/index", http.StatusFound)
	})
	mux.HandleFunc("/site/index", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Authlib-Injector-API-Location", "../ali/")
	})
	mux.HandleFunc("/ali/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"serverRoutes":{"api.mojang.com":"//accounts.example.org/base","sessionserver.mojang.com":"//bad/"}}`))
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	config := (&TestSuite{}).ToFallbackAPIServerAuthlibInjector(&App{AuthlibInjectorURL: server.URL + "/entry"}, "Test")
	fallback, err := NewFallbackAPIServer(&config)
	if !assert.NoError(t, err) {
		return
	}
	assert.Equal(t, "http://accounts.example.org/base/profiles/minecraft", fallback.ProfilesGetManyByNameURL)
	assert.Equal(t, server.URL+"/ali/sessionserver/session/minecraft/hasJoined", fallback.SessionVerifyURL)
	assert.Equal(t, server.URL+"/ali/sessionserver/session/minecraft/profile", fallback.SessionGetProfileByIDURL)
}

func TestAuthlibInjector(t *testing.T) {
	t.Parallel()
	// authlib-injector also expects a X-Authlib-Injector-API-Location header
	// on the authserver and sessionserver routes that it uses; those are
	// tested in auth_test.go and session_test.go.
	{
		ts := &TestSuite{}

		config := testConfig()
		ts.Setup(config)
		defer ts.Teardown()

		ts.CreateTestUser(t, ts.App, ts.Server, TEST_USERNAME)

		t.Run("Test /authlib-injector", ts.testAuthlibInjectorRoot)
		t.Run("Test /authlib-injector/api/user/profile/:playerUUID/:textureType", ts.testAuthlibInjectorTextureUploadDelete)
	}
	{
		ts := &TestSuite{}

		auxConfig := testConfig()
		auxConfig.Domain = "anotherdomain.example.com"
		ts.SetupAux(auxConfig)

		config := testConfig()
		config.FallbackAPIServers = []FallbackAPIServerConfig{
			ts.ToFallbackAPIServerAuthlibInjector(ts.AuxApp, "Aux"),
		}
		ts.Setup(config)
		defer ts.Teardown()

		t.Run("Test /authlib-injector, fallback API server", ts.testAuthlibInjectorRootFallback)
	}
}

func (ts *TestSuite) testAuthlibInjectorRoot(t *testing.T) {
	rec := ts.Get(t, ts.Server, "/authlib-injector", nil, nil)
	ts.CheckAuthlibInjectorHeader(t, ts.App, rec)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response authlibInjectorResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

	assert.Equal(t, ts.App.authlibInjectorRoutes(), response.ServerRoutes)
	assert.Equal(t, ts.App.FrontEndURL, response.Meta.Links.Homepage)
	assert.Equal(t, Unwrap(url.JoinPath(ts.App.FrontEndURL, "web/registration")), response.Meta.Links.Register)
	assert.Equal(t, []string{ts.App.Config.Domain}, response.SkinDomains)
	assert.True(t, response.Meta.FeatureNonEmailLogin)
}

func (ts *TestSuite) testAuthlibInjectorRootFallback(t *testing.T) {
	rec := ts.Get(t, ts.Server, "/authlib-injector", nil, nil)
	ts.CheckAuthlibInjectorHeader(t, ts.App, rec)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response authlibInjectorResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

	assert.ElementsMatch(t, []string{ts.App.Config.Domain, ts.AuxApp.Config.Domain}, response.SkinDomains)
	assert.True(t, response.Meta.FeatureNonEmailLogin)
}

func (ts *TestSuite) testAuthlibInjectorTextureUploadDelete(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken
	var player Player
	assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
	assert.Nil(t, UnmakeNullString(&player.SkinHash))
	assert.Nil(t, UnmakeNullString(&player.CapeHash))
	assert.Equal(t, SkinModelClassic, player.SkinModel)

	playerID, err := UUIDToID(player.UUID)
	assert.Nil(t, err)
	{
		// Successful skin upload
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		assert.Nil(t, writer.WriteField("model", ""))
		skinFileField, err := writer.CreateFormFile("file", "redSkin.png")
		assert.Nil(t, err)
		_, err = skinFileField.Write(RED_SKIN)
		assert.Nil(t, err)

		rec := ts.PutMultipart(t, ts.Server, "/authlib-injector/api/user/profile/"+playerID+"/skin", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusNoContent, rec.Code)

		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
		assert.Equal(t, RED_SKIN_HASH, *UnmakeNullString(&player.SkinHash))
		assert.Equal(t, SkinModelClassic, player.SkinModel)
	}
	{
		// Successful skin upload, slim model
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		assert.Nil(t, writer.WriteField("model", "slim"))
		skinFileField, err := writer.CreateFormFile("file", "blueSkin.png")
		assert.Nil(t, err)
		_, err = skinFileField.Write(BLUE_SKIN)
		assert.Nil(t, err)

		rec := ts.PutMultipart(t, ts.Server, "/authlib-injector/api/user/profile/"+playerID+"/skin", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusNoContent, rec.Code)

		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
		assert.Equal(t, BLUE_SKIN_HASH, *UnmakeNullString(&player.SkinHash))
		assert.Equal(t, SkinModelSlim, player.SkinModel)
	}
	{
		// Failed skin upload, invalid model
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		assert.Nil(t, writer.WriteField("model", "sloobludop"))
		skinFileField, err := writer.CreateFormFile("file", "blueSkin.png")
		assert.Nil(t, err)
		_, err = skinFileField.Write(BLUE_SKIN)
		assert.Nil(t, err)

		rec := ts.PutMultipart(t, ts.Server, "/authlib-injector/api/user/profile/"+playerID+"/skin", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	}
	{
		// Successful cape upload
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		skinFileField, err := writer.CreateFormFile("file", "redCape.png")
		assert.Nil(t, err)
		_, err = skinFileField.Write(RED_CAPE)
		assert.Nil(t, err)

		rec := ts.PutMultipart(t, ts.Server, "/authlib-injector/api/user/profile/"+playerID+"/cape", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusNoContent, rec.Code)

		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
		assert.Equal(t, RED_CAPE_HASH, *UnmakeNullString(&player.CapeHash))
	}
	{
		// Successful skin delete
		rec := ts.Delete(t, ts.Server, "/authlib-injector/api/user/profile/"+playerID+"/skin", nil, nil, &accessToken)
		assert.Equal(t, http.StatusNoContent, rec.Code)

		var skinDeletePlayer Player
		assert.Nil(t, ts.App.DB.First(&skinDeletePlayer, "name = ?", TEST_USERNAME).Error)
		assert.Nil(t, UnmakeNullString(&skinDeletePlayer.SkinHash))
	}
	{
		// Successful cape delete
		rec := ts.Delete(t, ts.Server, "/authlib-injector/api/user/profile/"+playerID+"/cape", nil, nil, &accessToken)
		assert.Equal(t, http.StatusNoContent, rec.Code)

		var capeDeletePlayer Player
		assert.Nil(t, ts.App.DB.First(&capeDeletePlayer, "name = ?", TEST_USERNAME).Error)
		assert.Nil(t, UnmakeNullString(&capeDeletePlayer.CapeHash))
	}
}
