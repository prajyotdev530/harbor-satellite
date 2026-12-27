package state

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/crane"
	v1 "github.com/google/go-containerregistry/pkg/v1"

	"github.com/container-registry/harbor-satellite/internal/shared/logger"
)

type CachedImage struct {
	Reference string `json:"reference"`
	SizeBytes int64  `json:"size_bytes"`
}

type catalogResponse struct {
	Repositories []string `json:"repositories"`
}

type tagsResponse struct {
	Tags []string `json:"tags"`
}

func collectCachedImages(ctx context.Context, registryHost string, insecure bool) ([]CachedImage, error) {
	log := logger.FromContext(ctx)
	client := &http.Client{Timeout: 30 * time.Second}

	repos, err := fetchCatalog(ctx, client, registryHost, insecure)
	if err != nil {
		return nil, fmt.Errorf("fetch catalog: %w", err)
	}

	var images []CachedImage
	for _, repo := range repos {
		tags, err := fetchTags(ctx, client, registryHost, repo, insecure)
		if err != nil {
			log.Warn().Err(err).Str("repo", repo).Msg("Skipping repo: failed to fetch tags")
			continue
		}
		for _, tag := range tags {
			ref := fmt.Sprintf("%s/%s:%s", registryHost, repo, tag)
			img, err := collectImageInfo(ref, crane.WithContext(ctx), insecure)
			if err != nil {
				log.Warn().Err(err).Str("ref", ref).Msg("Skipping image: failed to collect info")
				continue
			}
			images = append(images, img)
		}
	}

	if images == nil {
		return []CachedImage{}, nil
	}

	return images, nil
}

func collectImageInfo(ref string, ctxOpt crane.Option, insecure bool) (CachedImage, error) {
	opts := []crane.Option{ctxOpt}
	if insecure {
		opts = append(opts, crane.Insecure)
	}

	raw, err := crane.Manifest(ref, opts...)
	if err != nil {
		return CachedImage{}, fmt.Errorf("get manifest for %s: %w", ref, err)
	}

	size, err := computeManifestSize(raw)
	if err != nil {
		return CachedImage{}, fmt.Errorf("compute size for %s: %w", ref, err)
	}

	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(raw))

	return CachedImage{
		Reference: ref + "@" + digest,
		SizeBytes: size,
	}, nil
}

func computeManifestSize(raw []byte) (int64, error) {
	var probe struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return 0, fmt.Errorf("unmarshal manifest: %w", err)
	}

	switch probe.MediaType {
	case "application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json":
		return 0, errors.New("multi-arch manifest index not supported for size computation")
	}

	var m v1.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return 0, fmt.Errorf("unmarshal manifest: %w", err)
	}

	var total int64
	total += m.Config.Size
	for _, layer := range m.Layers {
		total += layer.Size
	}

	return total, nil
}

func registryScheme(insecure bool) string {
	if insecure {
		return "http"
	}

	return "https"
}

func fetchCatalog(ctx context.Context, client *http.Client, registryHost string, insecure bool) ([]string, error) {
	var repos []string

	next := fmt.Sprintf("%s://%s/v2/_catalog", registryScheme(insecure), registryHost)
	for next != "" {
		var page catalogResponse
		var err error
		if next, err = fetchPage(ctx, client, next, &page); err != nil {
			return nil, fmt.Errorf("catalog request: %w", err)
		}
		repos = append(repos, page.Repositories...)
	}

	return repos, nil
}

func fetchTags(ctx context.Context, client *http.Client, registryHost, repo string, insecure bool) ([]string, error) {
	var tags []string

	next := fmt.Sprintf("%s://%s/v2/%s/tags/list", registryScheme(insecure), registryHost, repo)
	for next != "" {
		var page tagsResponse
		var err error
		if next, err = fetchPage(ctx, client, next, &page); err != nil {
			return nil, fmt.Errorf("tags request: %w", err)
		}
		tags = append(tags, page.Tags...)
	}

	return tags, nil
}

// fetchPage decodes one page of a registry listing into page and returns the
// URL of the next page, or "" after the last one. Registries limit a page even
// when the request sets no limit: CNCF Distribution lists 100 repositories.
func fetchPage(ctx context.Context, client *http.Client, pageURL string, page any) (_ string, retErr error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return "", fmt.Errorf("create request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { retErr = errors.Join(retErr, resp.Body.Close()) }()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("registry returned %s", resp.Status)
	}

	if err := json.NewDecoder(resp.Body).Decode(page); err != nil {
		return "", fmt.Errorf("decode response: %w", err)
	}

	return nextPageURL(req.URL, resp.Header.Get("Link"))
}

// nextPageURL returns the target of a Link header, resolved against the URL of
// the page that carried it, or "" if there is no next page. The registry picks
// the target, so it may only point at another page of the same registry.
func nextPageURL(current *url.URL, link string) (string, error) {
	if link == "" {
		return "", nil
	}

	target, _, ok := strings.Cut(strings.TrimPrefix(link, "<"), ">")
	if !ok {
		return "", fmt.Errorf("invalid Link header %q", link)
	}

	next, err := current.Parse(target)
	if err != nil {
		return "", fmt.Errorf("invalid Link header %q: %w", link, err)
	}
	if next.Scheme != current.Scheme || next.Host != current.Host {
		return "", fmt.Errorf("next page %q is not on %s", next, current.Host)
	}
	if next.String() == current.String() {
		return "", fmt.Errorf("next page %q is the current page", next)
	}

	return next.String(), nil
}
