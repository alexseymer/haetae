package dockerproxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/alexseymer/haetae/internal/dockerallow"
)

// containerCreatePath is the Engine path (after version strip) that carries
// HostConfig.AutoRemove.
const containerCreatePath = "/containers/create"

type createHostConfig struct {
	AutoRemove bool `json:"AutoRemove"`
}

type createBody struct {
	HostConfig *createHostConfig `json:"HostConfig"`
}

// checkContainerCreateBody reads at most maxSmallBody bytes, refuses invalid or
// oversized JSON and HostConfig.AutoRemove=true, then replaces r.Body so the
// upstream receives the exact bytes.
func checkContainerCreateBody(w http.ResponseWriter, r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody {
		// Empty body is invalid JSON for create.
		writeRefuse(w)
		return false
	}
	limited := io.LimitReader(r.Body, maxSmallBody+1)
	data, err := io.ReadAll(limited)
	_ = r.Body.Close()
	if err != nil {
		writeRefuse(w)
		return false
	}
	if len(data) > maxSmallBody {
		writeRefuse(w)
		return false
	}
	var body createBody
	if err := json.Unmarshal(data, &body); err != nil {
		writeRefuse(w)
		return false
	}
	if body.HostConfig != nil && body.HostConfig.AutoRemove {
		writeRefuse(w)
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(data))
	r.ContentLength = int64(len(data))
	return true
}

func isContainerCreate(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	path = dockerallow.StripAPIVersion(path)
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return path == containerCreatePath
}
