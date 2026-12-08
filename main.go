package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"log/slog"

	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

const providerType = "openstack-barbican"
const displayNameKey = "plugin." + providerType + ".name"

//go:embed schema
var schemaFS embed.FS

type deployer struct{ plugin.NoopFinalizer }

func main() {
	githubplugin.Serve(plugin.ServeConfig(&deployer{}))
}

func (*deployer) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType: providerType, AccessProviderType: providerType,
		Capability: plugin.CapabilityDeploy, ProtocolVersion: plugin.ProtocolVersion,
		Category: "other", DisplayNameKey: displayNameKey, AccessDisplayNameKey: displayNameKey,
	}, nil
}

func (*deployer) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	config, err := plugin.LoadProviderSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemaFS)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{AccessSchemaJSON: access, ProviderSchemaJSON: config, I18n: i18n}, nil
}

func (*deployer) Process(ctx context.Context, req *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if req == nil || req.Deploy == nil {
		return nil, errors.New("certificate deployment payload is required")
	}
	var access accessConfig
	if err := json.Unmarshal([]byte(req.AccessConfigJSON), &access); err != nil {
		return nil, errors.New("invalid access configuration")
	}
	var config deployConfig
	if req.ExtendedConfigJSON != "" {
		if err := json.Unmarshal([]byte(req.ExtendedConfigJSON), &config); err != nil {
			return nil, errors.New("invalid deployment configuration")
		}
	}
	return deploy(ctx, access, config, req.Deploy, logger)
}
