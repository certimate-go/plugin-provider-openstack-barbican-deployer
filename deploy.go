package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/tokens"
	"github.com/gophercloud/gophercloud/v2/openstack/keymanager/v1/secrets"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

type accessConfig struct {
	AuthURL                     string `json:"authUrl"`
	Authentication              string `json:"authentication"`
	ApplicationCredentialID     string `json:"applicationCredentialId"`
	ApplicationCredentialSecret string `json:"applicationCredentialSecret"`
	Username                    string `json:"username"`
	Password                    string `json:"password"`
	UserDomainName              string `json:"userDomainName"`
	UserDomainID                string `json:"userDomainId"`
	ProjectName                 string `json:"projectName"`
	ProjectID                   string `json:"projectId"`
	ProjectDomainName           string `json:"projectDomainName"`
	ProjectDomainID             string `json:"projectDomainId"`
	Region                      string `json:"region"`
	EndpointInterface           string `json:"endpointInterface"`
	AllowInsecureConnections    bool   `json:"allowInsecureConnections"`
}

type deployConfig struct {
	SecretName       string `json:"secretName"`
	DeleteOldSecrets bool   `json:"deleteOldSecrets"`
}

func deploy(ctx context.Context, access accessConfig, config deployConfig, payload *plugin.DeployPayload, logger *slog.Logger) (*plugin.Result, error) {
	pair, err := certificatePair(payload)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(config.SecretName)
	if name == "" {
		domain, err := selectName("", pair.Leaf)
		if err != nil {
			return nil, err
		}
		name = strings.TrimRight(domain, ".") + "."
	}

	caChain := make([]*x509.Certificate, 0, len(pair.Certificate)-1)
	for _, der := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("invalid intermediate certificate")
		}
		caChain = append(caChain, cert)
	}
	bundle, err := pkcs12.Modern.Encode(pair.PrivateKey, pair.Leaf, caChain, "")
	if err != nil {
		return nil, errors.New("could not encode certificate and private key as PKCS#12")
	}

	opts, endpoints, err := access.options()
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: access.AllowInsecureConnections}
	defer transport.CloseIdleConnections()

	provider, err := openstack.NewClient(opts.IdentityEndpoint)
	if err != nil {
		return nil, errors.New("could not initialize Keystone client")
	}
	provider.HTTPClient = http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if err := openstack.AuthenticateV3(ctx, provider, &opts, gophercloud.EndpointOpts{}); err != nil {
		return nil, serviceError(ctx, "authenticate to Keystone", err)
	}
	auth, ok := provider.GetAuthResult().(tokens.CreateResult)
	if !ok {
		return nil, errors.New("Keystone returned no v3 authentication result")
	}
	catalog, err := auth.ExtractServiceCatalog()
	if err != nil {
		return nil, errors.New("could not read Keystone service catalog")
	}
	provider.EndpointLocator = func(opts gophercloud.EndpointOpts) (string, error) {
		return openstack.V3Endpoint(ctx, provider, catalog, opts)
	}
	client, err := openstack.NewKeyManagerV1(provider, endpoints)
	if err != nil {
		return nil, errors.New("could not locate Barbican in the Keystone service catalog")
	}
	if _, err := serviceURL(client.ResourceBaseURL()); err != nil {
		return nil, errors.New("Barbican catalog endpoint is invalid")
	}

	var oldIDs []string
	if config.DeleteOldSecrets {
		oldIDs, err = findOldSecrets(ctx, client, name)
		if err != nil {
			return nil, err
		}
	}
	result, err := secrets.Create(ctx, client, secrets.CreateOpts{
		Name:                   name,
		Payload:                base64.StdEncoding.EncodeToString(bundle),
		PayloadContentType:     "application/octet-stream",
		PayloadContentEncoding: "base64",
		SecretType:             secrets.OpaqueSecret,
	}).Extract()
	if err != nil {
		return nil, serviceError(ctx, "upload Barbican secret", err)
	}
	if result == nil {
		return nil, errors.New("Barbican returned no secret reference")
	}
	newID, err := secretID(result.SecretRef)
	if err != nil {
		return nil, err
	}
	if len(oldIDs) > 0 {
		if err := removeOldSecrets(ctx, client, oldIDs, newID); err != nil {
			return nil, fmt.Errorf("uploaded PKCS#12 secret but cleanup was incomplete: %w", err)
		}
	}
	if logger != nil {
		logger.Info("uploaded PKCS#12 certificate bundle to Barbican")
	}
	extended, err := json.Marshal(struct {
		SecretRef string `json:"secretRef"`
	}{SecretRef: client.ServiceURL("secrets", newID)})
	if err != nil {
		return nil, errors.New("could not encode Barbican deployment result")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{ExtendedDataJSON: string(extended)}}, nil
}

func (access accessConfig) options() (gophercloud.AuthOptions, gophercloud.EndpointOpts, error) {
	identity, err := serviceURL(access.AuthURL)
	if err != nil {
		return gophercloud.AuthOptions{}, gophercloud.EndpointOpts{}, errors.New("Keystone URL must be an HTTP(S) URL without credentials, a query, or a fragment")
	}
	opts := gophercloud.AuthOptions{IdentityEndpoint: identity.String()}
	switch access.Authentication {
	case "", "applicationCredential":
		if access.ApplicationCredentialID == "" || access.ApplicationCredentialSecret == "" {
			return opts, gophercloud.EndpointOpts{}, errors.New("Keystone application credential ID and secret are required")
		}
		opts.ApplicationCredentialID = access.ApplicationCredentialID
		opts.ApplicationCredentialSecret = access.ApplicationCredentialSecret
	case "password":
		if access.Username == "" || access.Password == "" || (access.ProjectID == "" && access.ProjectName == "") {
			return opts, gophercloud.EndpointOpts{}, errors.New("Keystone username, password, and project are required")
		}
		opts.Username, opts.Password = access.Username, access.Password
		opts.DomainID = access.UserDomainID
		if opts.DomainID == "" {
			opts.DomainName = access.UserDomainName
			if opts.DomainName == "" {
				opts.DomainName = "Default"
			}
		}
		opts.Scope = &gophercloud.AuthScope{ProjectID: access.ProjectID}
		if access.ProjectID == "" {
			opts.Scope.ProjectName = access.ProjectName
			opts.Scope.DomainID = access.ProjectDomainID
			if opts.Scope.DomainID == "" {
				opts.Scope.DomainName = access.ProjectDomainName
				if opts.Scope.DomainName == "" {
					opts.Scope.DomainID, opts.Scope.DomainName = opts.DomainID, opts.DomainName
				}
			}
		}
	default:
		return opts, gophercloud.EndpointOpts{}, errors.New("unsupported Keystone authentication method")
	}

	availability := gophercloud.Availability(access.EndpointInterface)
	switch availability {
	case "":
		availability = gophercloud.AvailabilityPublic
	case gophercloud.AvailabilityPublic, gophercloud.AvailabilityInternal, gophercloud.AvailabilityAdmin:
	default:
		return opts, gophercloud.EndpointOpts{}, errors.New("unsupported Barbican endpoint interface")
	}
	return opts, gophercloud.EndpointOpts{Region: access.Region, Availability: availability}, nil
}

func serviceURL(raw string) (*url.URL, error) {
	endpoint, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || endpoint.Hostname() == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") ||
		endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, errors.New("invalid service URL")
	}
	return endpoint, nil
}

func serviceError(ctx context.Context, operation string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var status gophercloud.ErrUnexpectedResponseCode
	if errors.As(err, &status) {
		return fmt.Errorf("%s: HTTP %d", operation, status.GetStatusCode())
	}
	return fmt.Errorf("%s failed", operation)
}
