package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/core/accesschecker"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

func probeAccess(ctx context.Context, access accessConfig) *core.AccessCheckResult {
	client := accesschecker.HTTPClient()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, client)
	config := clientcredentials.Config{
		TokenURL:     "https://clouddns.manageengine.com/oauth2/token/",
		ClientID:     string(access.ClientId),
		ClientSecret: string(access.ClientSecret),
		AuthStyle:    oauth2.AuthStyleAutoDetect,
	}
	token, err := config.Token(ctx)
	if err != nil {
		var authErr *oauth2.RetrieveError
		if errors.As(err, &authErr) {
			if authErr.ErrorCode == "invalid_client" {
				return accesschecker.AuthRejected(nil)
			}
			if authErr.Response != nil {
				return accesschecker.CredentialVerdict(authErr.Response.StatusCode, "oauth_error", nil)
			}
		}
		return accesschecker.Finish(err, 0, "", nil)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://clouddns.manageengine.com/v1/dns/domain", nil)
	if err != nil {
		return accesschecker.Inconclusive(core.ErrAccessCheckConfigInvalid.Error(), core.AccessCheckItemStatusSkipped, nil)
	}
	token.SetAuthHeader(req)
	req.Header.Set("Accept", "application/json")
	response, err := client.Do(req)
	if err != nil {
		return accesschecker.Finish(err, 0, "", nil)
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return accesschecker.CredentialVerdict(response.StatusCode, "", nil)
	}

	var body []json.RawMessage
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil || !(body != nil) {
		return accesschecker.Inconclusive(core.AccessCheckReasonRemoteError, core.AccessCheckItemStatusPassed, nil)
	}
	return accesschecker.Passed(nil)
}
