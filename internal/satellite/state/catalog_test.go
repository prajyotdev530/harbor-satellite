package state

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/container-registry/harbor-satellite/internal/shared/logger"
	"github.com/google/go-containerregistry/pkg/crane"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

func testContext() context.Context {
	log := zerolog.Nop()
	return context.WithValue(context.Background(), logger.LoggerKey, &log)
}

func writeJSON(t *testing.T, w http.ResponseWriter, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	require.NoError(t, json.NewEncoder(w).Encode(v))
}

func TestComputeManifestSize(t *testing.T) {
	tests := []struct {
		name     string
		manifest string
		wantSize int64
		wantErr  bool
	}{
		{
			name: "valid manifest with config and layers",
			manifest: `{
				"schemaVersion": 2,
				"config": {"size": 1500},
				"layers": [
					{"size": 10000},
					{"size": 20000}
				]
			}`,
			wantSize: 31500,
		},
		{
			name: "empty layers",
			manifest: `{
				"schemaVersion": 2,
				"config": {"size": 500},
				"layers": []
			}`,
			wantSize: 500,
		},
		{
			name: "single layer",
			manifest: `{
				"schemaVersion": 2,
				"config": {"size": 0},
				"layers": [{"size": 42}]
			}`,
			wantSize: 42,
		},
		{
			name: "multi-arch OCI index returns error",
			manifest: `{
				"schemaVersion": 2,
				"mediaType": "application/vnd.oci.image.index.v1+json",
				"manifests": [{"digest": "sha256:aaa", "size": 500}]
			}`,
			wantErr: true,
		},
		{
			name: "docker manifest list returns error",
			manifest: `{
				"schemaVersion": 2,
				"mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
				"manifests": [{"digest": "sha256:bbb", "size": 600}]
			}`,
			wantErr: true,
		},
		{
			name:     "invalid json",
			manifest: `not json`,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			size, err := computeManifestSize([]byte(tt.manifest))
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantSize, size)
		})
	}
}

func TestFetchCatalog(t *testing.T) {
	t.Run("returns repository list", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/v2/_catalog", r.URL.Path)
			writeJSON(t, w, catalogResponse{Repositories: []string{"library/nginx", "library/alpine"}})
		}))
		defer srv.Close()

		client := srv.Client()
		addr := strings.TrimPrefix(srv.URL, "http://")
		repos, err := fetchCatalog(context.Background(), client, addr, true)
		require.NoError(t, err)
		require.Equal(t, []string{"library/nginx", "library/alpine"}, repos)
	})

	t.Run("empty catalog", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, catalogResponse{Repositories: []string{}})
		}))
		defer srv.Close()

		client := srv.Client()
		addr := strings.TrimPrefix(srv.URL, "http://")
		repos, err := fetchCatalog(context.Background(), client, addr, true)
		require.NoError(t, err)
		require.Empty(t, repos)
	})

	t.Run("server error returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		client := srv.Client()
		addr := strings.TrimPrefix(srv.URL, "http://")
		_, err := fetchCatalog(context.Background(), client, addr, true)
		require.Error(t, err)
		require.Contains(t, err.Error(), "500")
	})

	t.Run("unreachable server returns error", func(t *testing.T) {
		client := &http.Client{}
		_, err := fetchCatalog(context.Background(), client, "127.0.0.1:1", true)
		require.Error(t, err)
	})
}

func TestFetchTags(t *testing.T) {
	t.Run("returns tag list", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "/v2/library/nginx/tags/list", r.URL.Path)
			writeJSON(t, w, tagsResponse{Tags: []string{"latest", "1.25"}})
		}))
		defer srv.Close()

		client := srv.Client()
		addr := strings.TrimPrefix(srv.URL, "http://")
		tags, err := fetchTags(context.Background(), client, addr, "library/nginx", true)
		require.NoError(t, err)
		require.Equal(t, []string{"latest", "1.25"}, tags)
	})

	t.Run("empty tags", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, tagsResponse{Tags: []string{}})
		}))
		defer srv.Close()

		client := srv.Client()
		addr := strings.TrimPrefix(srv.URL, "http://")
		tags, err := fetchTags(context.Background(), client, addr, "library/nginx", true)
		require.NoError(t, err)
		require.Empty(t, tags)
	})

	t.Run("server error returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		client := srv.Client()
		addr := strings.TrimPrefix(srv.URL, "http://")
		_, err := fetchTags(context.Background(), client, addr, "nonexistent", true)
		require.Error(t, err)
	})
}

// pagedRegistry serves items two at a time under path, the way a registry
// splits a long listing, and returns its host.
func pagedRegistry(t *testing.T, path string, items []string, response func([]string) any) string {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, path, r.URL.Path)

		start := 0
		if last := r.URL.Query().Get("last"); last != "" {
			start = slices.Index(items, last) + 1
		}
		end := min(start+2, len(items))
		if end < len(items) {
			w.Header().Set("Link", fmt.Sprintf(`<%s?last=%s&n=2>; rel="next"`, path, url.QueryEscape(items[end-1])))
		}
		writeJSON(t, w, response(items[start:end]))
	}))
	t.Cleanup(srv.Close)

	return strings.TrimPrefix(srv.URL, "http://")
}

func TestFetchCatalogReadsEveryPage(t *testing.T) {
	want := []string{"library/alpine", "library/busybox", "library/nginx", "library/redis", "team/app"}
	addr := pagedRegistry(t, "/v2/_catalog", want, func(page []string) any {
		return catalogResponse{Repositories: page}
	})

	repos, err := fetchCatalog(context.Background(), http.DefaultClient, addr, true)
	require.NoError(t, err)
	require.Equal(t, want, repos)
}

func TestFetchTagsReadsEveryPage(t *testing.T) {
	want := []string{"1.0", "1.1", "1.2", "1.3", "latest"}
	addr := pagedRegistry(t, "/v2/team/app/tags/list", want, func(page []string) any {
		return tagsResponse{Tags: page}
	})

	tags, err := fetchTags(context.Background(), http.DefaultClient, addr, "team/app", true)
	require.NoError(t, err)
	require.Equal(t, want, tags)
}

func TestNextPageURL(t *testing.T) {
	const page = "https://registry.example.com:5000/v2/_catalog?last=a&n=100"

	tests := []struct {
		name    string
		link    string
		want    string
		wantErr string
	}{
		{name: "no header"},
		{
			name: "relative",
			link: `</v2/_catalog?last=b&n=100>; rel="next"`,
			want: "https://registry.example.com:5000/v2/_catalog?last=b&n=100",
		},
		{
			name: "absolute",
			link: `<https://registry.example.com:5000/v2/_catalog?last=b&n=100>; rel="next"`,
			want: "https://registry.example.com:5000/v2/_catalog?last=b&n=100",
		},
		{name: "malformed", link: "/v2/_catalog?last=b", wantErr: "invalid Link header"},
		{name: "other host", link: `<https://other.example.com/v2/_catalog?last=b>; rel="next"`, wantErr: "is not on"},
		{name: "downgrade to http", link: `<http://registry.example.com:5000/v2/_catalog?last=b>; rel="next"`, wantErr: "is not on"},
		{name: "same page", link: `<` + page + `>; rel="next"`, wantErr: "is the current page"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			current, err := url.Parse(page)
			require.NoError(t, err)

			got, err := nextPageURL(current, tt.link)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}

func TestCollectCachedImages(t *testing.T) {
	t.Run("empty catalog returns empty slice", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(t, w, catalogResponse{Repositories: []string{}})
		}))
		defer srv.Close()

		addr := strings.TrimPrefix(srv.URL, "http://")
		ctx := testContext()
		images, err := collectCachedImages(ctx, addr, true)
		require.NoError(t, err)
		require.Empty(t, images)
		require.NotNil(t, images)
	})

	t.Run("skips repos with failed tag fetch", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v2/_catalog" {
				writeJSON(t, w, catalogResponse{Repositories: []string{"badrepo"}})
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		addr := strings.TrimPrefix(srv.URL, "http://")
		ctx := testContext()
		images, err := collectCachedImages(ctx, addr, true)
		require.NoError(t, err)
		require.Empty(t, images)
	})

	t.Run("unreachable registry returns error", func(t *testing.T) {
		ctx := testContext()
		_, err := collectCachedImages(ctx, "127.0.0.1:1", true)
		require.Error(t, err)
	})
}

func TestCollectImageInfo_MissingManifest(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")
	_, err := collectImageInfo(addr+"/library/nginx:latest", crane.WithContext(context.Background()), true)
	require.Error(t, err)
}

func TestCollectImageInfo_FullFlow(t *testing.T) {
	configDigest := "sha256:aabbccddee00112233445566778899aabbccddee00112233445566778899aabb"
	layer1Digest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	layer2Digest := "sha256:2222222222222222222222222222222222222222222222222222222222222222"

	manifest := fmt.Sprintf(`{
		"schemaVersion": 2,
		"mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": {"mediaType": "application/vnd.oci.image.config.v1+json", "size": 1000, "digest": "%s"},
		"layers": [
			{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "size": 5000, "digest": "%s"},
			{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "size": 3000, "digest": "%s"}
		]
	}`, configDigest, layer1Digest, layer2Digest)

	expectedDigest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest)))

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
			w.WriteHeader(http.StatusOK)
		case "/v2/library/nginx/manifests/latest":
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, err := w.Write([]byte(manifest))
			require.NoError(t, err)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	addr := strings.TrimPrefix(srv.URL, "https://")

	img, err := collectImageInfo(addr+"/library/nginx:latest", crane.WithContext(context.Background()), true)
	require.NoError(t, err)
	require.Contains(t, img.Reference, "library/nginx:latest@"+expectedDigest)
	require.Equal(t, int64(9000), img.SizeBytes)
}
