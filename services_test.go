package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"github.com/google/uuid"
	"github.com/labstack/echo/v5"
	"github.com/samber/mo"
	"github.com/stretchr/testify/assert"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const SERVICES_EXISTING_USERNAME = "ExistingUser"
const SERVICES_FALLBACK_PLAYER_ID = "11111111222233334444555566667777"

func TestServices(t *testing.T) {
	t.Parallel()
	{
		ts := &TestSuite{}

		auxConfig := testConfig()
		ts.SetupAux(auxConfig)

		config := testConfig()
		fallback := ts.ToFallbackAPIServerAuthlibInjector(ts.AuxApp, "Aux")
		fallback.ForwardSkins = false
		config.FallbackAPIServers = []FallbackAPIServerConfig{fallback}
		ts.Setup(config)
		defer ts.Teardown()

		ts.CreateTestUser(t, ts.App, ts.Server, TEST_USERNAME)
		ts.CreateTestUser(t, ts.App, ts.Server, SERVICES_EXISTING_USERNAME)
		ts.CreateTestUser(t, ts.AuxApp, ts.AuxServer, TEST_USERNAME)
		ts.CreateTestUser(t, ts.AuxApp, ts.AuxServer, TEST_OTHER_USERNAME)

		// Set the red skin on the aux TEST_USERNAME user
		var user User
		assert.Nil(t, ts.AuxApp.DB.First(&user, "username = ?", TEST_USERNAME).Error)
		player := user.Players[0]
		assert.Nil(t, ts.AuxApp.SetSkinAndSave(&player, bytes.NewReader(RED_SKIN)))

		t.Run("Test GET /player/attributes", ts.testServicesPlayerAttributes)
		t.Run("Test POST /player/certificates", ts.testServicesPlayerCertificates)
		t.Run("Test POST /player/report", ts.testServicesPlayerReport)
		t.Run("Test PUT /minecraft/profile/name/:playerName", ts.testServicesChangeName)
		t.Run("Test DELETE /minecraft/profile/skins/active", ts.testServicesResetSkin)
		t.Run("Test DELETE /minecraft/profile/capes/active", ts.testServicesHideCape)
		t.Run("Test GET /minecraft/profile", ts.testServicesProfileInformation)
		t.Run("Test POST /minecraft/profile/skins", ts.testServicesUploadSkin)
		t.Run("Test GET /minecraft/profile/namechange", ts.testServicesNameChange)
		t.Run("Test GET /minecraft/profile/name/:playerName/available", ts.testServicesNameAvailability)
		t.Run("Test GET /privacy/blocklist", ts.testServicesPrivacyBlocklist)
		t.Run("Test GET /rollout/v1/msamigration", ts.testServicesMSAMigration)
		t.Run("Test POST /publickey", ts.testServicesPublicKeys)
		t.Run("Test POST /minecraft/profile/lookup/bulk/byname", ts.makeTestAccountPlayerNamesToIDs("/minecraft/profile/lookup/bulk/byname"))
		t.Run("Test GET /minecraft/profile/lookup/:id", ts.testServicesIDToPlayerName)
	}
	{
		ts := &TestSuite{}

		config := testConfig()
		config.AllowSkins = false
		ts.Setup(config)
		defer ts.Teardown()

		ts.CreateTestUser(t, ts.App, ts.Server, TEST_USERNAME)

		t.Run("Test POST /minecraft/profile/skins, skins not allowed", ts.testServicesUploadSkinSkinsNotAllowed)
	}
	{
		ts := &TestSuite{}

		config := testConfig()
		ts.Setup(config)
		defer ts.Teardown()

		defaultSkinPath := path.Join(ts.App.Config.StateDirectory, "default-skin", "default-slim.png")
		assert.Nil(t, os.MkdirAll(path.Dir(defaultSkinPath), os.ModePerm))
		assert.Nil(t, os.WriteFile(defaultSkinPath, RED_SKIN, 0666))

		ts.CreateTestUser(t, ts.App, ts.Server, TEST_USERNAME)

		t.Run("Test GET /minecraft/profile, default skin", ts.testServicesProfileDefaultSkin)
	}
	{
		// The stub's URL goes into the config, so it must outlive Setup. The
		// mutex orders subtest writes against handler-goroutine reads.
		var texturesJSON syncString
		stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/session/minecraft/profile/"+SERVICES_FALLBACK_PLAYER_ID {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			value := base64.StdEncoding.EncodeToString([]byte(texturesJSON.get()))
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"id":"` + SERVICES_FALLBACK_PLAYER_ID + `","name":"Fallback",` +
				`"properties":[{"name":"textures","value":"` + value + `"}]}`))
		}))
		defer stub.Close()

		ts := &TestSuite{}

		fallback := defaultFallbackAPIServer()
		fallback.Nickname = "Stub"
		fallback.URLs = mo.NewEither3Arg3[
			fallbackAPIServerDiscoveryConfig,
			fallbackAPIServerAuthlibInjectorConfig,
			fallbackAPIServerLegacyConfig,
		](fallbackAPIServerLegacyConfig{
			SessionURL:  stub.URL,
			AccountURL:  stub.URL,
			ServicesURL: stub.URL,
			SkinDomains: []string{},
		})
		fallback.CacheTTLSeconds = 0

		config := testConfig()
		config.FallbackAPIServers = []FallbackAPIServerConfig{fallback}
		ts.Setup(config)
		defer ts.Teardown()

		ts.CreateTestUser(t, ts.App, ts.Server, TEST_USERNAME)
		var player Player
		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
		player.FallbackPlayer = SERVICES_FALLBACK_PLAYER_ID
		assert.Nil(t, ts.App.DB.Save(&player).Error)

		t.Run("Test GET /minecraft/profile, Mojang-shaped fallback textures", ts.makeTestServicesProfileMojangShapedFallback(&texturesJSON))
	}
}

func (ts *TestSuite) testServicesProfileDefaultSkin(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	var player Player
	assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
	assert.False(t, player.SkinHash.Valid)

	rec := ts.Get(t, ts.Server, "/minecraft/profile", nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response ServicesProfile
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

	assert.Equal(t, 1, len(response.Skins))
	skin := response.Skins[0]
	assert.Equal(t, player.UUID, skin.ID)
	assert.Equal(t, "ACTIVE", skin.State)
	assert.Equal(t, ts.App.TexturesURL+"/texture/default-skin/default-slim.png", skin.URL)
	assert.Equal(t, SkinModelSlim, strings.ToLower(skin.Variant))
}

func (ts *TestSuite) testServicesPlayerReport(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken
	var target User
	assert.Nil(t, ts.App.DB.First(&target, "username = ?", SERVICES_EXISTING_USERNAME).Error)
	assert.NotEmpty(t, target.Players)
	targetPlayer := target.Players[0]
	targetID := Unwrap(UUIDToID(targetPlayer.UUID))

	usernameReportID := uuid.NewString()
	usernameReport := map[string]any{
		"version": 1, "id": strings.ReplaceAll(usernameReportID, "-", ""), "reportType": "USERNAME",
		"report": map[string]any{
			"reportedEntity":  map[string]any{"profileId": targetID},
			"opinionComments": "The current name is abusive.",
		},
	}
	rec := ts.PostJSON(t, ts.Server, "/player/report", usernameReport, nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	assert.Empty(t, rec.Body.String())

	var stored Report
	assert.Nil(t, ts.App.DB.First(&stored, "id = ?", usernameReportID).Error)
	assert.Equal(t, ReportTypeUsername, stored.Type)
	assert.Equal(t, targetPlayer.Name, stored.CapturedName.String)
	assert.Equal(t, ReportStatusOpen, stored.Status)

	// Replaying the exact request is idempotent; changing it under the same ID is not.
	rec = ts.PostJSON(t, ts.Server, "/player/report", usernameReport, nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)
	usernameReport["report"].(map[string]any)["opinionComments"] = "Different evidence."
	rec = ts.PostJSON(t, ts.Server, "/player/report", usernameReport, nil, &accessToken)
	assert.Equal(t, http.StatusConflict, rec.Code)

	invalidSkinReport := map[string]any{
		"version": 1, "id": strings.ReplaceAll(uuid.NewString(), "-", ""), "reportType": "SKIN",
		"report": map[string]any{
			"reportedEntity": map[string]any{"profileId": targetID},
			"reason":         "IMMINENT_HARM", "skinUrl": "https://example.invalid/skin.png",
		},
	}
	rec = ts.PostJSON(t, ts.Server, "/player/report", invalidSkinReport, nil, &accessToken)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	assert.NoError(t, ts.App.SetSkinAndSave(&targetPlayer, bytes.NewReader(RED_SKIN)))
	assert.NoError(t, ts.App.SetCapeAndSave(&targetPlayer, bytes.NewReader(RED_CAPE)))
	reportedSkinURL := Unwrap(ts.App.SkinURL(RED_SKIN_HASH))
	skinReportID := uuid.NewString()
	skinReport := map[string]any{
		"version": 1, "id": strings.ReplaceAll(skinReportID, "-", ""), "reportType": "SKIN",
		"report": map[string]any{
			"reportedEntity": map[string]any{"profileId": targetID},
			"reason":         "HATE_SPEECH", "skinUrl": reportedSkinURL,
		},
	}
	rec = ts.PostJSON(t, ts.Server, "/player/report", skinReport, nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)
	var storedSkin Report
	assert.NoError(t, ts.App.DB.First(&storedSkin, "id = ?", skinReportID).Error)
	assert.Equal(t, RED_SKIN_HASH, storedSkin.CapturedSkinHash.String)
	assert.Equal(t, RED_CAPE_HASH, storedSkin.CapturedCapeHash.String)
	assert.Equal(t, RED_SKIN, storedSkin.CapturedSkinData)
	assert.Equal(t, RED_CAPE, storedSkin.CapturedCapeData)

	// Review evidence remains the reported snapshot even after the profile changes.
	assert.NoError(t, ts.App.SetSkinAndSave(&targetPlayer, bytes.NewReader(BLUE_SKIN)))
	assert.NoError(t, ts.App.DB.First(&storedSkin, "id = ?", skinReportID).Error)
	assert.Equal(t, RED_SKIN_HASH, storedSkin.CapturedSkinHash.String)
	assert.Equal(t, RED_SKIN, storedSkin.CapturedSkinData)

	chatReportID := uuid.NewString()
	chatReport := map[string]any{
		"version": 1, "id": strings.ReplaceAll(chatReportID, "-", ""), "reportType": "CHAT",
		"report": map[string]any{
			"reportedEntity": map[string]any{"profileId": targetID}, "reason": "HATE_SPEECH",
			"evidence": map[string]any{"messages": []any{map[string]any{
				"index": 0, "profileId": targetID, "sessionId": strings.ReplaceAll(uuid.NewString(), "-", ""),
				"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "salt": 1, "lastSeen": []string{},
				"message": "reported text", "signature": "", "messageReported": true,
			}}},
		},
	}
	rec = ts.PostJSON(t, ts.Server, "/player/report", chatReport, nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)
	var storedChat Report
	assert.Nil(t, ts.App.DB.First(&storedChat, "id = ?", chatReportID).Error)
	assert.Equal(t, ReportAttestationUnattested, storedChat.Attestation)
	var evidence []ReportEvidenceMessage
	assert.Nil(t, json.Unmarshal(storedChat.EvidenceJSON, &evidence))
	if assert.Len(t, evidence, 1) {
		assert.Equal(t, reportMessageMissingSignature, evidence[0].Status)
	}

	lifetime, refresh := ts.App.Config.PlayerCertsLifetime, ts.App.Config.PlayerCertsRefresh
	defer func() { ts.App.Config.PlayerCertsLifetime, ts.App.Config.PlayerCertsRefresh = lifetime, refresh }()
	for _, disabledLifetime := range []int{0, 30} {
		ts.App.Config.PlayerCertsLifetime, ts.App.Config.PlayerCertsRefresh = disabledLifetime, 60
		for _, prefix := range []string{"", "/services", "/authlib-injector/minecraftservices"} {
			chatReport["id"] = uuid.NewString()
			rec = ts.PostJSON(t, ts.Server, prefix+"/player/report", chatReport, nil, &accessToken)
			assert.Equal(t, http.StatusForbidden, rec.Code)
			legacyReport := map[string]any{"id": uuid.NewString(), "report": chatReport["report"]}
			rec = ts.PostJSON(t, ts.Server, prefix+"/player/report", legacyReport, nil, &accessToken)
			assert.Equal(t, http.StatusForbidden, rec.Code)
		}
		for _, report := range []map[string]any{usernameReport, skinReport} {
			report["id"] = uuid.NewString()
			rec = ts.PostJSON(t, ts.Server, "/player/report", report, nil, &accessToken)
			assert.Equal(t, http.StatusOK, rec.Code)
		}
	}
}

func (ts *TestSuite) testServicesProfileInformation(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	var player Player
	assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
	{
		rec := ts.Get(t, ts.Server, "/minecraft/profile", nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response ServicesProfile
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		// Skin should not be forwarded from the AuxServer since ForwardSkins is
		// false
		assert.Equal(t, Unwrap(UUIDToID(player.UUID)), response.ID)
		assert.Equal(t, player.Name, response.Name)
		assert.Equal(t, []ServicesProfileSkin{}, response.Skins)
	}
	{
		// Now, set the skin on the user
		assert.Nil(t, ts.App.SetSkinAndSave(&player, bytes.NewReader(RED_SKIN)))

		// And try again
		rec := ts.Get(t, ts.Server, "/minecraft/profile", nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response ServicesProfile
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		// The response should have the new skin
		skin := response.Skins[0]
		assert.Equal(t, player.UUID, skin.ID)
		assert.Equal(t, "ACTIVE", skin.State)
		assert.Equal(t, Unwrap(ts.App.SkinURL(*UnmakeNullString(&player.SkinHash))), skin.URL)
		assert.Equal(t, player.SkinModel, strings.ToLower(skin.Variant))

		// Reset the user's skin
		assert.Nil(t, ts.App.SetSkinAndSave(&player, nil))
	}
}

func (ts *TestSuite) testServicesPlayerAttributes(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	{
		rec := ts.Get(t, ts.Server, "/player/attributes", nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response playerAttributesResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.True(t, response.Privileges.OnlineChat.Enabled)
		assert.True(t, response.Privileges.MultiplayerServer.Enabled)
		assert.Equal(t, ChatModeEnabled, response.ChatPreferences.TextCommunication)
		assert.Nil(t, response.BanStatus.BannedScopes.Multiplayer)
	}
	{
		var user User
		assert.Nil(t, ts.App.DB.First(&user, "username = ?", TEST_USERNAME).Error)
		reasonID := 21
		message := "Repeated harassment"
		expiresAt := time.Now().Add(time.Hour)
		ban, err := ts.App.CreateBan(BanTypeUser, user.UUID, &reasonID, &message, &expiresAt)
		assert.Nil(t, err)

		rec := ts.Get(t, ts.Server, "/player/attributes", nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)
		var response playerAttributesResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.False(t, response.Privileges.OnlineChat.Enabled)
		assert.False(t, response.Privileges.MultiplayerServer.Enabled)
		assert.Equal(t, ChatModeDisabled, response.ChatPreferences.TextCommunication)
		assert.Equal(t, ban.ID, response.BanStatus.BannedScopes.Multiplayer.BanID)
		assert.Equal(t, "21", response.BanStatus.BannedScopes.Multiplayer.Reason)
		assert.Equal(t, message, *response.BanStatus.BannedScopes.Multiplayer.ReasonMessage)
		assert.NotNil(t, response.BanStatus.BannedScopes.Multiplayer.Expires)
		assert.Nil(t, ts.App.DB.Delete(&ban).Error)
	}
	{
		var user User
		assert.Nil(t, ts.App.DB.First(&user, "username = ?", TEST_USERNAME).Error)
		user.ChatMode = ChatModeDisabled
		assert.Nil(t, ts.App.DB.Save(&user).Error)

		rec := ts.PostForm(t, ts.Server, "/player/attributes", url.Values{}, nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)
		var response playerAttributesResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.False(t, response.Privileges.OnlineChat.Enabled)
		assert.True(t, response.Privileges.MultiplayerServer.Enabled)
		assert.Equal(t, ChatModeDisabled, response.ChatPreferences.TextCommunication)

		user.ChatMode = ChatModeEnabled
		assert.Nil(t, ts.App.DB.Save(&user).Error)
	}

	{
		// Should fail if we send an invalid access token
		rec := ts.Get(t, ts.Server, "/player/attributes", nil, Ptr("invalid"))
		assert.Equal(t, http.StatusUnauthorized, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
	}
}

func (ts *TestSuite) testServicesPlayerCertificates(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	{
		rec := ts.PostForm(t, ts.Server, "/player/certificates", url.Values{}, nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)
		assert.Equal(t, "no-store", rec.Header().Get("Cache-Control"))

		var response playerCertificatesResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		expiresAt := Unwrap(time.Parse(time.RFC3339Nano, response.ExpiresAt))
		refreshedAfter := Unwrap(time.Parse(time.RFC3339Nano, response.RefreshedAfter))
		assert.InDelta(t, float64(ts.Config.PlayerCertsLifetime), time.Until(expiresAt).Seconds(), 2)
		assert.InDelta(t, float64(ts.Config.PlayerCertsRefresh), time.Until(refreshedAfter).Seconds(), 2)

		var certificates []PlayerCertificate
		assert.Nil(t, ts.App.DB.Find(&certificates).Error)
		assert.Len(t, certificates, 1)
		assert.NotEmpty(t, certificates[0].PublicKeyDER)
		assert.True(t, verifyCertificateV2(&ts.App.PrivateKey.PublicKey, &certificates[0]))
		// Minecraft 1.19.0 verifies V1 over ASCII expiry milliseconds followed
		// by a PEM public key with 76-character Base64 lines, not a DB record.
		encoded := base64.StdEncoding.EncodeToString(certificates[0].PublicKeyDER)
		payload := strconv.FormatInt(expiresAt.UnixMilli(), 10) + "-----BEGIN RSA PUBLIC KEY-----\n"
		for len(encoded) > 0 {
			n := min(76, len(encoded))
			payload += encoded[:n] + "\n"
			encoded = encoded[n:]
		}
		payload += "-----END RSA PUBLIC KEY-----\n"
		signature := Unwrap(base64.StdEncoding.DecodeString(response.PublicKeySignature))
		digest := sha1.Sum([]byte(payload))
		assert.NoError(t, rsa.VerifyPKCS1v15(&ts.App.PrivateKey.PublicKey, crypto.SHA1, digest[:], signature))
		digest = sha1.Sum([]byte("0" + payload))
		assert.Error(t, rsa.VerifyPKCS1v15(&ts.App.PrivateKey.PublicKey, crypto.SHA1, digest[:], signature))

		rec = ts.PostForm(t, ts.Server, "/player/certificates", url.Values{}, nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)
		var cached playerCertificatesResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&cached))
		assert.Equal(t, response, cached)
		assert.Nil(t, ts.App.DB.Find(&certificates).Error)
		assert.Len(t, certificates, 1)
	}
	{
		lifetime, refresh := ts.App.Config.PlayerCertsLifetime, ts.App.Config.PlayerCertsRefresh
		defer func() { ts.App.Config.PlayerCertsLifetime, ts.App.Config.PlayerCertsRefresh = lifetime, refresh }()
		for _, disabledLifetime := range []int{0, 30} {
			ts.App.Config.PlayerCertsLifetime, ts.App.Config.PlayerCertsRefresh = disabledLifetime, 60
			ts.App.PlayerCertificateCacheLock.Lock()
			clear(ts.App.PlayerCertificateCache)
			ts.App.PlayerCertificateCacheLock.Unlock()
			rec := ts.PostForm(t, ts.Server, "/player/certificates", url.Values{}, nil, &accessToken)
			assert.Equal(t, http.StatusOK, rec.Code)
			var response playerCertificatesResponse
			assert.NoError(t, json.NewDecoder(rec.Body).Decode(&response))
			assert.NotEmpty(t, response.PublicKeySignature)
			assert.NotEmpty(t, response.PublicKeySignatureV2)
			if disabledLifetime == 0 {
				assert.Equal(t, DISTANT_FUTURE, Unwrap(time.Parse(time.RFC3339Nano, response.ExpiresAt)))
			}
			var count int64
			assert.NoError(t, ts.App.DB.Model(&PlayerCertificate{}).Count(&count).Error)
			assert.EqualValues(t, 1, count)
		}
		ts.App.PlayerCertificateCacheLock.Lock()
		clear(ts.App.PlayerCertificateCache)
		ts.App.PlayerCertificateCacheLock.Unlock()
	}
	{
		// Should fail if we send an invalid access token
		rec := ts.PostForm(t, ts.Server, "/player/certificates", url.Values{}, nil, Ptr("invalid"))
		assert.Equal(t, http.StatusUnauthorized, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
	}
}

func (ts *TestSuite) testServicesUploadSkin(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	{
		// Successful update
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		assert.Nil(t, writer.WriteField("variant", "slim"))
		skinFileField, err := writer.CreateFormFile("file", "redSkin.png")
		assert.Nil(t, err)
		_, err = skinFileField.Write(RED_SKIN)
		assert.Nil(t, err)

		rec := ts.PostMultipart(t, ts.Server, "/minecraft/profile/skins", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)
	}
	{
		// Should fail if we submit an empty skin
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		assert.Nil(t, writer.WriteField("variant", "slim"))
		_, err := writer.CreateFormFile("file", "redSkin.png")
		assert.Nil(t, err)

		rec := ts.PostMultipart(t, ts.Server, "/minecraft/profile/skins", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.Equal(t, "Could not read image data.", *response.ErrorMessage)
	}
	{
		// Should fail if we omit the skin
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		assert.Nil(t, writer.WriteField("variant", "slim"))

		rec := ts.PostMultipart(t, ts.Server, "/minecraft/profile/skins", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.Equal(t, "content is marked non-null but is null", *response.ErrorMessage)
	}
	{
		// Should fail if we send an invalid skin
		body := &bytes.Buffer{}
		writer := multipart.NewWriter(body)

		assert.Nil(t, writer.WriteField("variant", "slim"))
		skinFileField, err := writer.CreateFormFile("file", "invalidSkin.png")
		assert.Nil(t, err)
		_, err = skinFileField.Write(INVALID_SKIN)
		assert.Nil(t, err)

		rec := ts.PostMultipart(t, ts.Server, "/minecraft/profile/skins", body, writer, nil, &accessToken)
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.Equal(t, "Could not read image data.", *response.ErrorMessage)
	}
}

func (ts *TestSuite) testServicesUploadSkinSkinsNotAllowed(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	// Should fail if skins are not allowed
	body := &bytes.Buffer{}
	writer := multipart.NewWriter(body)

	assert.Nil(t, writer.WriteField("variant", "slim"))
	skinFileField, err := writer.CreateFormFile("file", "redSkin.png")
	assert.Nil(t, err)
	_, err = skinFileField.Write(RED_SKIN)
	assert.Nil(t, err)

	rec := ts.PostMultipart(t, ts.Server, "/minecraft/profile/skins", body, writer, nil, &accessToken)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	var response YggdrasilErrorResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
	assert.Equal(t, "Changing your skin is not allowed.", *response.ErrorMessage)
}

func (ts *TestSuite) testServicesResetSkin(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	var player Player
	assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
	{
		// Successful reset skin
		// Set a skin on the user
		assert.Nil(t, ts.App.SetSkinAndSave(&player, bytes.NewReader(RED_SKIN)))

		req := httptest.NewRequest(http.MethodDelete, "/minecraft/profile/skins/active", nil)
		req.Header.Add("Authorization", "Bearer "+accessToken)
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var resetSkinPlayer Player
		assert.Nil(t, ts.App.DB.First(&resetSkinPlayer, "name = ?", TEST_USERNAME).Error)
		assert.Nil(t, UnmakeNullString(&resetSkinPlayer.SkinHash))
	}
	{
		// Should fail if we send an invalid access token

		req := httptest.NewRequest(http.MethodDelete, "/minecraft/profile/skins/active", nil)
		req.Header.Add("Authorization", "Bearer "+"invalid")
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	}
}

func (ts *TestSuite) testServicesHideCape(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	var player Player
	assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
	{
		// Successful reset cape
		// Set a cape on the user
		assert.Nil(t, ts.App.SetCapeAndSave(&player, bytes.NewReader(RED_CAPE)))

		req := httptest.NewRequest(http.MethodDelete, "/minecraft/profile/capes/active", nil)
		req.Header.Add("Authorization", "Bearer "+accessToken)
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		// assert.Nil(t, ts.App.DB.First(&user, "username = ?", TEST_USERNAME).Error)
		// assert.Nil(t, UnmakeNullString(&user.CapeHash))
	}
	{
		// Should fail if we send an invalid access token

		req := httptest.NewRequest(http.MethodDelete, "/minecraft/profile/capes/active", nil)
		req.Header.Add("Authorization", "Bearer "+"invalid")
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	}
}

func (ts *TestSuite) testServicesChangeName(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	var player Player
	assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_USERNAME).Error)
	{
		// Successful name change
		player.ForcedNameChangeBanID = MakeNullString(Ptr("name-ban"))
		player.UsingBannedSkinBanID = MakeNullString(Ptr("skin-ban"))
		assert.Nil(t, ts.App.DB.Save(&player).Error)

		newName := "NewName"
		req := httptest.NewRequest(http.MethodPut, "/minecraft/profile/name/"+newName, nil)
		req.Header.Add("Authorization", "Bearer "+accessToken)
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)

		var response ServicesProfile
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, Unwrap(UUIDToID(player.UUID)), response.ID)
		assert.Equal(t, newName, response.Name)

		// New name should be in the database
		var updatedPlayer Player
		assert.Nil(t, ts.App.DB.First(&updatedPlayer, "uuid = ?", player.UUID).Error)
		assert.Equal(t, newName, updatedPlayer.Name)
		assert.False(t, updatedPlayer.ForcedNameChangeBanID.Valid)
		assert.Equal(t, "skin-ban", updatedPlayer.UsingBannedSkinBanID.String)

		// Change it back
		updatedPlayer.Name = TEST_USERNAME
		assert.Nil(t, ts.App.DB.Save(&updatedPlayer).Error)
	}
	{
		// Invalid name should fail
		newName := "AReallyLongAndThusInvalidName"
		req := httptest.NewRequest(http.MethodPut, "/minecraft/profile/name/"+newName, nil)
		req.Header.Add("Authorization", "Bearer "+accessToken)
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var response changeNameErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		validateNameError := ts.App.ValidatePlayerName(newName)
		assert.Equal(t, validateNameError.Error(), response.ErrorMessage)

		// Database should not be changed
		assert.Nil(t, ts.App.DB.First(&player, "uuid = ?", player.UUID).Error)
		assert.Equal(t, TEST_USERNAME, player.Name)
	}
	{
		// Existing name should fail
		newName := SERVICES_EXISTING_USERNAME
		req := httptest.NewRequest(http.MethodPut, "/minecraft/profile/name/"+newName, nil)
		req.Header.Add("Authorization", "Bearer "+accessToken)
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusForbidden, rec.Code)

		var response changeNameErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, "That player name is taken.", response.ErrorMessage)
		assert.Equal(t, "DUPLICATE", response.Details.Status)

		// Database should not be changed
		assert.Nil(t, ts.App.DB.First(&player, "uuid = ?", player.UUID).Error)
		assert.Equal(t, TEST_USERNAME, player.Name)
	}
	{
		// Should fail if we send an invalid access token
		newName := "NewName"
		req := httptest.NewRequest(http.MethodPut, "/minecraft/profile/name/"+newName, nil)
		req.Header.Add("Authorization", "Bearer "+"invalid")
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	}
}

func (ts *TestSuite) testServicesNameChange(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	rec := ts.Get(t, ts.Server, "/minecraft/profile/namechange", nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response nameChangeResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
}

func (ts *TestSuite) testServicesNameAvailability(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken
	{
		// Available name
		playerName := "NewName"

		rec := ts.Get(t, ts.Server, "/minecraft/profile/name/"+playerName+"/available", nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response nameAvailabilityResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, "AVAILABLE", response.Status)
	}
	{
		// Invalid player name should fail
		playerName := "AReallyLongAndThusInvalidPlayerName"

		rec := ts.Get(t, ts.Server, "/minecraft/profile/name/"+playerName+"/available", nil, &accessToken)
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, "CONSTRAINT_VIOLATION", *response.Error)
	}
	{
		// Taken player name
		playerName := SERVICES_EXISTING_USERNAME

		rec := ts.Get(t, ts.Server, "/minecraft/profile/name/"+playerName+"/available", nil, &accessToken)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response nameAvailabilityResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, "DUPLICATE", response.Status)
	}
}

func (ts *TestSuite) testServicesPrivacyBlocklist(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	rec := ts.Get(t, ts.Server, "/privacy/blocklist", nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response blocklistResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

	assert.Equal(t, 0, len(response.BlockedProfiles))
}

func (ts *TestSuite) testServicesMSAMigration(t *testing.T) {
	accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

	rec := ts.Get(t, ts.Server, "/rollout/v1/msamigration", nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func validateSerializedKey(t *testing.T, serializedKey string) {
	pubKeyBytes, err := base64.StdEncoding.DecodeString(serializedKey)
	assert.Nil(t, err)

	_, err = x509.ParsePKIXPublicKey(pubKeyBytes)
	assert.Nil(t, err)
}

func serializedKeysContain(t *testing.T, serializedKeys []SerializedKey, target rsa.PublicKey) bool {
	for _, serializedKey := range serializedKeys {
		key, err := SerializedKeyToPublicKey(serializedKey)
		assert.Nil(t, err)
		if err == nil && key.Equal(&target) {
			return true
		}
	}
	return false
}

func TestServicesPublicKeysUsesDistinctKeySets(t *testing.T) {
	profilePrivateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if !assert.NoError(t, err) {
		return
	}
	certificatePrivateKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if !assert.NoError(t, err) {
		return
	}

	publicKeys := NewPublicKeys()
	publicKeys.PlayerCertificateKeys.Add(certificatePrivateKey.PublicKey)
	publicKeys.ProfilePropertyKeys.Add(profilePrivateKey.PublicKey)
	app := &App{PublicKeys: NewLocked(publicKeys)}
	server := echo.New()
	server.GET("/publickeys", ServicesPublicKeys(app))
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/publickeys", nil))
	assert.Equal(t, http.StatusOK, rec.Code)

	var response PublicKeysResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
	assert.Len(t, response.PlayerCertificateKeys, 1)
	assert.Len(t, response.ProfilePropertyKeys, 1)
	assert.True(t, serializedKeysContain(t, response.PlayerCertificateKeys, certificatePrivateKey.PublicKey))
	assert.True(t, serializedKeysContain(t, response.ProfilePropertyKeys, profilePrivateKey.PublicKey))
}

func (ts *TestSuite) testServicesPublicKeys(t *testing.T) {
	rec := ts.Get(t, ts.Server, "/publickeys", nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)

	var response PublicKeysResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

	for _, key := range response.PlayerCertificateKeys {
		validateSerializedKey(t, key.PublicKey)
	}
	for _, key := range response.ProfilePropertyKeys {
		validateSerializedKey(t, key.PublicKey)
	}
	for _, key := range response.AuthenticationKeys {
		validateSerializedKey(t, key.PublicKey)
	}

	assert.Len(t, response.PlayerCertificateKeys, 2)
	assert.Len(t, response.ProfilePropertyKeys, 2)
	assert.Len(t, response.AuthenticationKeys, 2)
	assert.True(t, serializedKeysContain(t, response.PlayerCertificateKeys, ts.App.PrivateKey.PublicKey))
	assert.True(t, serializedKeysContain(t, response.PlayerCertificateKeys, ts.AuxApp.PrivateKey.PublicKey))
	assert.True(t, serializedKeysContain(t, response.ProfilePropertyKeys, ts.App.PrivateKey.PublicKey))
	assert.True(t, serializedKeysContain(t, response.ProfilePropertyKeys, ts.AuxApp.PrivateKey.PublicKey))
	assert.True(t, serializedKeysContain(t, response.AuthenticationKeys, ts.App.PrivateKey.PublicKey))
	assert.True(t, serializedKeysContain(t, response.AuthenticationKeys, ts.AuxApp.PrivateKey.PublicKey))
}

func (ts *TestSuite) testServicesIDToPlayerName(t *testing.T) {
	{
		// Non-fallback
		var player Player
		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME).Error)

		rec := ts.Get(t, ts.Server, "/minecraft/profile/lookup/"+player.UUID, nil, nil)
		assert.Equal(t, http.StatusOK, rec.Code)
		var response PlayerNameToIDResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, response.Name, player.Name)
		assert.Equal(t, response.ID, Unwrap(UUIDToID(player.UUID)))
	}
	{
		// Fallback
		var player Player
		assert.Nil(t, ts.AuxApp.DB.First(&player, "name = ?", TEST_OTHER_PLAYER_NAME).Error)

		rec := ts.Get(t, ts.Server, "/minecraft/profile/lookup/"+player.UUID, nil, nil)
		assert.Equal(t, http.StatusOK, rec.Code)
		var response PlayerNameToIDResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, response.Name, player.Name)
		assert.Equal(t, response.ID, Unwrap(UUIDToID(player.UUID)))
	}
}

func (ts *TestSuite) makeTestAccountPlayerNamesToIDs(url string) func(t *testing.T) {
	return func(t *testing.T) {
		payload := []string{TEST_USERNAME, "nonexistent"}
		body, err := json.Marshal(payload)
		assert.Nil(t, err)

		req := httptest.NewRequest(http.MethodPost, url, bytes.NewBuffer(body))
		rec := httptest.NewRecorder()
		ts.Server.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		var response []PlayerNameToIDResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		// Get the real UUID
		var player Player
		result := ts.App.DB.First(&player, "name = ?", TEST_USERNAME)
		assert.Nil(t, result.Error)
		id, err := UUIDToID(player.UUID)
		assert.Nil(t, err)

		// There should only be one user, the nonexistent user should not be present
		assert.Equal(t, []PlayerNameToIDResponse{{Name: TEST_USERNAME, ID: id}}, response)
	}
}

type syncString struct {
	mu    sync.Mutex
	value string
}

func (s *syncString) get() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.value
}

func (s *syncString) set(value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value = value
}

func (ts *TestSuite) makeTestServicesProfileMojangShapedFallback(texturesJSON *syncString) func(t *testing.T) {
	return func(t *testing.T) {
		accessToken := ts.authenticate(t, TEST_USERNAME, TEST_PASSWORD).AccessToken

		profileSkins := func(t *testing.T) []ServicesProfileSkin {
			rec := ts.Get(t, ts.Server, "/minecraft/profile", nil, &accessToken)
			assert.Equal(t, http.StatusOK, rec.Code)
			var response ServicesProfile
			assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
			return response.Skins
		}

		t.Run("classic skin with no metadata", func(t *testing.T) {
			texturesJSON.set(`{"textures":{"SKIN":{"url":"https://textures.example/abc"}}}`)
			skins := profileSkins(t)
			assert.Equal(t, 1, len(skins))
			assert.Equal(t, "https://textures.example/abc", skins[0].URL)
			assert.Equal(t, strings.ToUpper(SkinModelClassic), skins[0].Variant)
		})

		t.Run("slim skin with metadata", func(t *testing.T) {
			texturesJSON.set(`{"textures":{"SKIN":{"url":"https://textures.example/def","metadata":{"model":"slim"}}}}`)
			skins := profileSkins(t)
			assert.Equal(t, 1, len(skins))
			assert.Equal(t, strings.ToUpper(SkinModelSlim), skins[0].Variant)
		})

		t.Run("cape but no skin", func(t *testing.T) {
			texturesJSON.set(`{"textures":{"CAPE":{"url":"https://textures.example/cape"}}}`)
			assert.Equal(t, []ServicesProfileSkin{}, profileSkins(t))
		})

		t.Run("no textures at all", func(t *testing.T) {
			texturesJSON.set(`{"textures":{}}`)
			assert.Equal(t, []ServicesProfileSkin{}, profileSkins(t))
		})
	}
}
