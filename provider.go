package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/manageengine"
)

const (
	providerType = "manageengine-dns"
	accessType   = "manageengine-dns"
)

type accessConfig struct {
	ClientId     setting `json:"clientId"`
	ClientSecret setting `json:"clientSecret"`
}

func (c accessConfig) validate() error {
	if c.ClientId == "" {
		return fmt.Errorf("DNS access config requires %s", "clientId")
	}
	if c.ClientSecret == "" {
		return fmt.Errorf("DNS access config requires %s", "clientSecret")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	config := upstream.NewDefaultConfig()
	config.ClientID = string(access.ClientId)
	config.ClientSecret = string(access.ClientSecret)
	if opts.TTL > 0 {
		config.TTL = opts.TTL
	}
	return upstream.NewDNSProviderConfig(config)
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
