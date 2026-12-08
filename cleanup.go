package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/keymanager/v1/secrets"
)

var uuidPattern = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

func secretID(reference string) (string, error) {
	endpoint, err := serviceURL(reference)
	if err != nil {
		return "", errors.New("Barbican returned an invalid secret reference")
	}
	id := path.Base(endpoint.Path)
	if path.Base(path.Dir(endpoint.Path)) != "secrets" || !uuidPattern.MatchString(id) {
		return "", errors.New("Barbican returned an invalid secret reference")
	}
	return id, nil
}

func findOldSecrets(ctx context.Context, client *gophercloud.ServiceClient, name string) ([]string, error) {
	query := url.Values{"name": {name}}
	var ids []string
	for offset := 0; ; {
		var page struct {
			Total   *int `json:"total"`
			Secrets []struct {
				Name      string `json:"name"`
				Reference string `json:"secret_ref"`
			} `json:"secrets"`
		}
		if err := readPage(ctx, client, "secrets", query, offset, &page); err != nil {
			return nil, err
		}
		for _, entry := range page.Secrets {
			if entry.Name != name {
				continue
			}
			id, err := secretID(entry.Reference)
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
		offset += len(page.Secrets)
		if page.Total == nil || (len(page.Secrets) == 0 && offset < *page.Total) {
			return nil, errors.New("Barbican returned an incomplete secrets list")
		}
		if offset >= *page.Total {
			return ids, nil
		}
	}
}

func listContainerSecrets(ctx context.Context, client *gophercloud.ServiceClient) (map[string]bool, error) {
	referenced := make(map[string]bool)
	query := url.Values{}
	for offset := 0; ; {
		var page struct {
			Total      *int `json:"total"`
			Containers []struct {
				Secrets []struct {
					Reference string `json:"secret_ref"`
				} `json:"secret_refs"`
			} `json:"containers"`
		}
		if err := readPage(ctx, client, "containers", query, offset, &page); err != nil {
			return nil, err
		}
		for _, container := range page.Containers {
			for _, secret := range container.Secrets {
				id, err := secretID(secret.Reference)
				if err != nil {
					return nil, err
				}
				referenced[id] = true
			}
		}
		offset += len(page.Containers)
		if page.Total == nil || (len(page.Containers) == 0 && offset < *page.Total) {
			return nil, errors.New("Barbican returned an incomplete containers list")
		}
		if offset >= *page.Total {
			return referenced, nil
		}
	}
}

func readPage(ctx context.Context, client *gophercloud.ServiceClient, resource string, query url.Values, offset int, page any) error {
	query.Set("limit", "100")
	query.Set("offset", strconv.Itoa(offset))
	_, err := client.Get(ctx, client.ServiceURL(resource)+"?"+query.Encode(), page, nil)
	if err != nil {
		return serviceError(ctx, "list Barbican "+resource, err)
	}
	return nil
}

func removeOldSecrets(ctx context.Context, client *gophercloud.ServiceClient, ids []string, newID string) error {
	referenced, err := listContainerSecrets(ctx, client)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id == newID || referenced[id] {
			continue
		}
		var registered struct {
			Total     *int              `json:"total"`
			Consumers []json.RawMessage `json:"consumers"`
		}
		_, err := client.Get(ctx, client.ServiceURL("secrets", id, "consumers"), &registered, nil)
		if err != nil {
			return serviceError(ctx, "check old Barbican secret consumers", err)
		}
		if registered.Total == nil {
			return errors.New("Barbican returned an invalid secret consumer list")
		}
		if *registered.Total != 0 || len(registered.Consumers) != 0 {
			continue
		}
		if err := secrets.Delete(ctx, client, id).ExtractErr(); err != nil && !gophercloud.ResponseCodeIs(err, http.StatusNotFound) {
			return serviceError(ctx, "delete old Barbican secret", err)
		}
	}
	return nil
}
