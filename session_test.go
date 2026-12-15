package main

import (
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"github.com/stretchr/testify/assert"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestSession(t *testing.T) {
	t.Parallel()
	{
		ts := &TestSuite{}

		config := testConfig()
		ts.Setup(config)
		defer ts.Teardown()

		ts.CreateTestUser(t, ts.App, ts.Server, TEST_USERNAME)

		t.Run("Test /authlib-injector/sessionserver/session/minecraft/profile/:id", ts.testSessionProfileAuthlibInjector)
		t.Run("Test /session/minecraft/hasJoined", ts.testSessionHasJoined)
		t.Run("Test /session/minecraft/join", ts.testSessionJoin)
		t.Run("Test legacy join and check", ts.testSessionLegacyJoinAndCheck)
		t.Run("Test /session/minecraft/profile/:id", ts.testSessionProfile)
		t.Run("Test /blockedservers, empty", ts.testSessionBlockedServersEmpty)
		t.Run("Test /heartbeat.jsp and /mppass", ts.testSessionHeartbeatAndMpPass)
	}
	{
		ts := &TestSuite{}

		config := testConfig()
		config.BlockedServers = []string{"bad.example.com", ".evil.net", "123.45.67.89"}
		ts.Setup(config)
		defer ts.Teardown()

		t.Run("Test /blockedservers", ts.testSessionBlockedServers)
	}
}

func TestSessionFallbackHasJoined(t *testing.T) {
	const (
		playerName = "FallbackUser"
		playerID   = "00000000000000000000000000000001"
		clientIP   = "203.0.113.1"
	)

	queries := make(chan url.Values, 4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		queries <- query
		w.Header().Set("Content-Type", "application/json")

		switch query.Get("serverId") {
		case "invalid-json":
			_, _ = w.Write([]byte("{"))
		case "wrong-name":
			_ = json.NewEncoder(w).Encode(SessionProfileResponse{ID: playerID, Name: "OtherUser"})
		case "invalid-id":
			_ = json.NewEncoder(w).Encode(SessionProfileResponse{ID: "invalid", Name: playerName})
		default:
			_ = json.NewEncoder(w).Encode(SessionProfileResponse{ID: playerID, Name: playerName})
		}
	}))
	defer upstream.Close()

	ts := &TestSuite{}
	config := testConfig()
	ts.Setup(config)
	defer ts.Teardown()

	fallbackConfig := defaultFallbackAPIServer()
	fallbackConfig.Nickname = "Fallback"
	ts.App.FallbackAPIServers["Fallback"] = &FallbackAPIServer{
		Config:           &fallbackConfig,
		SessionVerifyURL: upstream.URL,
	}
	ts.App.FallbackAPIServerNicknames = []string{"Fallback"}

	request := func(serverID string) *httptest.ResponseRecorder {
		path := "/session/minecraft/hasJoined?" + url.Values{
			"username": {playerName},
			"serverId": {serverID},
			"ip":       {clientIP},
		}.Encode()
		return ts.Get(t, ts.Server, path, nil, nil)
	}

	rec := request("valid")
	assert.Equal(t, http.StatusOK, rec.Code)
	var response SessionProfileResponse
	assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
	assert.Equal(t, playerID, response.ID)
	assert.Equal(t, playerName, response.Name)
	query := <-queries
	assert.Equal(t, playerName, query.Get("username"))
	assert.Equal(t, "valid", query.Get("serverId"))
	assert.Equal(t, clientIP, query.Get("ip"))

	for _, serverID := range []string{"invalid-json", "wrong-name", "invalid-id"} {
		rec = request(serverID)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		query = <-queries
		assert.Equal(t, clientIP, query.Get("ip"))
	}
}

func (ts *TestSuite) testSessionLegacyJoinAndCheck(t *testing.T) {
	authenticateRes := ts.authenticate(t, TEST_PLAYER_NAME, TEST_PASSWORD)
	serverID := "legacy-server"
	joinParams := url.Values{
		"user":      {TEST_PLAYER_NAME},
		"sessionId": {authenticateRes.AccessToken},
		"serverId":  {serverID},
	}

	rec := ts.Get(t, ts.Server, "/game/joinserver.jsp?"+joinParams.Encode(), nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "OK", rec.Body.String())

	checkParams := url.Values{"user": {TEST_PLAYER_NAME}, "serverId": {serverID}}
	rec = ts.Get(t, ts.Server, "/game/checkserver.jsp?"+checkParams.Encode(), nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "YES", rec.Body.String())

	joinParams.Set("sessionId", "invalid")
	rec = ts.Get(t, ts.Server, "/game/joinserver.jsp?"+joinParams.Encode(), nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "Bad login", rec.Body.String())

	var player Player
	assert.Nil(t, ts.App.DB.Preload("User").First(&player, "name = ?", TEST_PLAYER_NAME).Error)
	reasonID := 29
	ban, err := ts.App.CreateBan(BanTypePlayer, player.UUID, &reasonID, nil, nil)
	assert.Nil(t, err)

	joinParams.Set("sessionId", authenticateRes.AccessToken)
	rec = ts.Get(t, ts.Server, "/game/joinserver.jsp?"+joinParams.Encode(), nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "Bad login", rec.Body.String())

	rec = ts.Get(t, ts.Server, "/game/checkserver.jsp?"+checkParams.Encode(), nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "NO", rec.Body.String())
	assert.Nil(t, ts.App.DB.Delete(&ban).Error)
}

func (ts *TestSuite) testSessionJoin(t *testing.T) {
	// First, authenticate to get a token pair
	authenticateRes := ts.authenticate(t, TEST_PLAYER_NAME, TEST_PASSWORD)
	accessToken := authenticateRes.AccessToken

	var player Player
	result := ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME)
	assert.Nil(t, result.Error)

	selectedProfile := Unwrap(UUIDToID(player.UUID))
	serverID := "0000000000000000000000000000000000000000"
	{
		// Successful join
		payload := sessionJoinRequest{
			AccessToken:     accessToken,
			SelectedProfile: selectedProfile,
			ServerID:        serverID,
		}
		rec := ts.PostJSON(t, ts.Server, "/session/minecraft/join", payload, nil, nil)
		assert.Equal(t, http.StatusNoContent, rec.Code)

		// Player ServerID should be set
		result = ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME)
		assert.Nil(t, result.Error)

		assert.Equal(t, serverID, *UnmakeNullString(&player.ServerID))
	}
	{
		// Join should fail if we send an invalid access token

		// Start with an invalid ServerID
		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME).Error)
		player.ServerID = MakeNullString(nil)
		assert.Nil(t, ts.App.DB.Save(&player).Error)

		payload := sessionJoinRequest{
			AccessToken:     "invalid",
			SelectedProfile: selectedProfile,
			ServerID:        serverID,
		}
		rec := ts.PostJSON(t, ts.Server, "/session/minecraft/join", payload, nil, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.Equal(t, "ForbiddenOperationException", *response.Error)

		// Player ServerID should be invalid
		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME).Error)
		assert.False(t, player.ServerID.Valid)
	}
	{
		// A multiplayer ban must fail before a join record is written.
		var user User
		assert.Nil(t, ts.App.DB.First(&user, "uuid = ?", player.UserUUID).Error)
		reasonID := 29
		ban, err := ts.App.CreateBan(BanTypeUser, user.UUID, &reasonID, nil, nil)
		assert.Nil(t, err)

		payload := sessionJoinRequest{
			AccessToken:     accessToken,
			SelectedProfile: selectedProfile,
			ServerID:        serverID,
		}
		rec := ts.PostJSON(t, ts.Server, "/session/minecraft/join", payload, nil, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.Equal(t, "DraslAccountBanned", *response.Error)
		assert.Contains(t, *response.ErrorMessage, "Fraud")

		assert.Nil(t, ts.App.DB.First(&player, "uuid = ?", player.UUID).Error)
		assert.False(t, player.ServerID.Valid)
		assert.Nil(t, ts.App.DB.Delete(&ban).Error)
	}
}

func (ts *TestSuite) testSessionHasJoined(t *testing.T) {
	var player Player
	result := ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME)
	assert.Nil(t, result.Error)

	serverID := "0000000000000000000000000000000000000000"
	// Start with a valid ServerID
	assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME).Error)
	player.ServerID = MakeNullString(&serverID)
	assert.Nil(t, ts.App.DB.Save(&player).Error)

	{
		// Successful hasJoined
		url := "/session/minecraft/hasJoined?username=" + player.Name + "&serverId=" + serverID + "&ip=" + "127.0.0.1"
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response SessionProfileResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, Unwrap(UUIDToID(player.UUID)), response.ID)
		assert.Equal(t, player.Name, response.Name)
	}
	{
		// A name ban is represented using both old and new authlib keys.
		ban, err := ts.App.CreateBan(BanTypeName, player.Name, nil, nil, nil)
		assert.Nil(t, err)
		url := "/session/minecraft/profile/" + player.UUID
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response SessionProfileResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.Equal(t, []SessionProfileAction{NewSessionProfileAction(ProfileActionForcedNameChange)}, response.ProfileActions)

		hasJoinedURL := "/session/minecraft/hasJoined?username=" + player.Name + "&serverId=" + serverID
		rec = ts.Get(t, ts.Server, hasJoinedURL, nil, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code)
		assert.Nil(t, ts.App.DB.Delete(&ban).Error)
	}
	{
		// hasJoined should fail if we send an invalid server ID

		// Start with a valid ServerID
		assert.Nil(t, ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME).Error)
		player.ServerID = MakeNullString(&serverID)
		assert.Nil(t, ts.App.DB.Save(&player).Error)

		url := "/session/minecraft/hasJoined?username=" + player.Name + "&serverId=" + "invalid" + "&ip=" + "127.0.0.1"
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusForbidden, rec.Code)
	}
}

func (ts *TestSuite) testSessionProfileAuthlibInjector(t *testing.T) {
	var player Player
	result := ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME)
	assert.Nil(t, result.Error)
	{
		// Successfully get profile

		url := "/authlib-injector/sessionserver/session/minecraft/profile/" + Unwrap(UUIDToID(player.UUID))
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response SessionProfileResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, Unwrap(UUIDToID(player.UUID)), response.ID)
		assert.Equal(t, player.Name, response.Name)

		// Should have uploadableTextures
		assert.True(t, slices.Contains(
			response.Properties,
			SessionProfileProperty{Name: "uploadableTextures", Value: "skin,cape"},
		))
	}
}

func (ts *TestSuite) testSessionProfile(t *testing.T) {
	var player Player
	result := ts.App.DB.First(&player, "name = ?", TEST_PLAYER_NAME)
	assert.Nil(t, result.Error)
	{
		// Successfully get profile

		url := "/session/minecraft/profile/" + Unwrap(UUIDToID(player.UUID))
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response SessionProfileResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, Unwrap(UUIDToID(player.UUID)), response.ID)
		assert.Equal(t, player.Name, response.Name)

		// Should not have uploadableTextures
		assert.False(t, slices.ContainsFunc(
			response.Properties,
			func(property SessionProfileProperty) bool {
				return property.Name == "uploadableTextures"
			},
		))
	}
	{
		// Successfully get profile with dashes in UUID

		url := "/session/minecraft/profile/" + player.UUID
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusOK, rec.Code)

		var response SessionProfileResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))

		assert.Equal(t, Unwrap(UUIDToID(player.UUID)), response.ID)
		assert.Equal(t, player.Name, response.Name)
	}
	{
		// If the UUID doesn't exist, we should get a StatusNoContent
		url := "/session/minecraft/profile/" + "00000000000000000000000000000000"
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusNoContent, rec.Code)
	}
	{
		// If the UUID is invalid, we should get a StatusBadRequest with an error message
		url := "/session/minecraft/profile/" + "invalid"
		rec := ts.Get(t, ts.Server, url, nil, nil)
		assert.Equal(t, http.StatusBadRequest, rec.Code)

		var response YggdrasilErrorResponse
		assert.Nil(t, json.NewDecoder(rec.Body).Decode(&response))
		assert.Equal(t, "Not a valid UUID: "+"invalid", *response.ErrorMessage)
	}
}

func (ts *TestSuite) testSessionBlockedServersEmpty(t *testing.T) {
	rec := ts.Get(t, ts.Server, "/blockedservers", nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "", rec.Body.String())
}

func (ts *TestSuite) testSessionBlockedServers(t *testing.T) {
	rec := ts.Get(t, ts.Server, "/blockedservers", nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)

	sum1 := sha1.Sum([]byte("bad.example.com"))
	sum2 := sha1.Sum([]byte(".evil.net"))
	sum3 := sha1.Sum([]byte("123.45.67.89"))
	expected := strings.Join([]string{hex.EncodeToString(sum1[:]), hex.EncodeToString(sum2[:]), hex.EncodeToString(sum3[:])}, "\n")
	assert.Equal(t, expected, rec.Body.String())
}

func (ts *TestSuite) testSessionHeartbeatAndMpPass(t *testing.T) {
	// POST /heartbeat.jsp with form data port=25565 and salt=test
	form := url.Values{}
	form.Set("port", "25565")
	form.Set("salt", "test")
	rec := ts.PostForm(t, ts.Server, "/heartbeat.jsp", form, nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "192.0.2.1:25565", rec.Body.String())

	// GET /heartbeat.jsp?port=25566 (omit salt)
	rec = ts.Get(t, ts.Server, "/heartbeat.jsp?port=25566", nil, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "192.0.2.1:25566", rec.Body.String())

	// Invalid /heartbeat.jsp (omit port)
	rec = ts.Get(t, ts.Server, "/heartbeat.jsp", nil, nil)
	assert.Equal(t, http.StatusBadRequest, rec.Code)

	// Authenticate to get access token
	authRes := ts.authenticate(t, TEST_PLAYER_NAME, TEST_PASSWORD)
	accessToken := authRes.AccessToken

	// Valid /mppass (omit port => default 25565)
	// IP defaults to 192.0.2.1 in echo during tests
	rec = ts.Get(t, ts.Server, "/mppass?ip=192.0.2.1", nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)
	md5sum := md5.Sum([]byte("test" + TEST_PLAYER_NAME))
	expected := hex.EncodeToString(md5sum[:])
	assert.Equal(t, expected, rec.Body.String())

	// Valid mppass (with port set as 25566)
	rec = ts.Get(t, ts.Server, "/mppass?ip=192.0.2.1&port=25566", nil, &accessToken)
	assert.Equal(t, http.StatusOK, rec.Code)
	md5sum = md5.Sum([]byte("missingno" + TEST_PLAYER_NAME))
	expected = hex.EncodeToString(md5sum[:])
	assert.Equal(t, expected, rec.Body.String())

	// Invalid /mppass (missing access token)
	rec = ts.Get(t, ts.Server, "/mppass?ip=192.0.2.1", nil, nil)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Invalid /mppass (server is offline)
	rec = ts.Get(t, ts.Server, "/mppass?ip=192.0.2.1&port=25567", nil, &accessToken)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}
