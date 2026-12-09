package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {
	if access.ApiKey != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.gigahost.no/api/v0/dns/zones", nil)
		if err != nil {
			return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
		}
		req.Header.Set("Authorization", "Bearer "+string(access.ApiKey))
		response, err := accesschecker.HTTPClient().Do(req)
		if err != nil {
			return accesschecker.Finish(err, 0, "", nil)
		}
		defer response.Body.Close()
		if response.StatusCode/100 != 2 {
			return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
		}
		var body struct {
			Value []json.RawMessage `json:"data"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Value != nil) {
			return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
		}
		return accesschecker.Passed(nil)
	}
	if access.Username == "" || access.Password == "" {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	payload, err := json.Marshal(map[string]string{"username": string(access.Username), "password": string(access.Password)})
	if err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.gigahost.no/api/v0/authenticate", bytes.NewReader(payload))
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	client := accesschecker.HTTPClient()
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}
	var body struct {
		Data struct {
			Token string `json:"token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body.Data.Token != "") {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	return accesschecker.Passed(nil)
}
