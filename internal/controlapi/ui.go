// SPDX-License-Identifier: AGPL-3.0-only

package controlapi

import (
	"errors"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// The dashboard is installable (PWA): the manifest must be served with its own
// media type. Go's mime table only knows it when the host has a mime.types that
// lists it, which is not something to depend on.
func init() {
	_ = mime.AddExtensionType(".webmanifest", "application/manifest+json")
}

// ErrUIDirNotDirectory is returned when api.ui_dir names something that is not
// a directory.
var ErrUIDirNotDirectory = errors.New("api.ui_dir is not a directory")

// registerUI mounts the static dashboard directory under /ui/. No auth: the
// page has to load before its scripts can attach a token to /api calls, which
// is exactly how clash's external-ui works (mihomo serves /ui outside the
// authenticated router group too).
//
// http.FileServer already handles Last-Modified, Range (so multi-MB JS bundles
// stream on a flaky LAN), and Content-Type by extension, and it is read-only --
// there is nothing here to reimplement. What is added on top:
//
//   - /ui (no slash) redirects to /ui/, because FileServer does not serve a
//     directory listing at the un-slashed path;
//   - a request that escapes the directory ("..%2f.." tricks) is rejected
//     rather than walking out onto the filesystem;
//   - unknown paths get a plain 404, not a directory listing.
func (s *Server) registerUI(mux *http.ServeMux) {
	root := s.cfg.UIDir
	realRoot, realRootErr := filepath.EvalSymlinks(root)
	checkWithin := func(path string) bool {
		if realRootErr == nil {
			return isPathWithinRealRoot(realRoot, path)
		}
		return isPathWithinRoot(root, path)
	}
	mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ui/", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/ui/", func(w http.ResponseWriter, r *http.Request) {
		// The dashboard is a set of plain files that are edited and re-uploaded
		// in place, and the pages and the scripts they load must come from the
		// same deploy: without this header a browser happily pairs a cached
		// index.html with a fresh nav.js (observed: the theme switch rendered
		// twice, in the header and in the nav). no-cache still allows a 304
		// revalidation via Last-Modified, so the cost is one round trip.
		w.Header().Set("Cache-Control", "no-cache")
		// ServeMux already cleans the path before matching, but stay explicit:
		// nothing under /ui/ may name a parent directory.
		if strings.Contains(r.URL.Path, "..") {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/ui/")
		full := filepath.Join(root, filepath.FromSlash(name))
		// Guard against symlinks inside the directory pointing outward: serve
		// only files whose resolved location is still under root.
		if !checkWithin(full) {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
		// A directory serves its index.html when there is one, and falls back
		// to FileServer's listing otherwise: a layout without an index.html
		// would 404 on the root page if the name were hard-coded.
		if st, err := os.Stat(full); err == nil && st.IsDir() {
			indexPath := filepath.Join(full, "index.html")
			if _, err := os.Stat(indexPath); err != nil {
				http.ServeFile(w, r, full) // FileServer's directory listing
				return
			}
			if !checkWithin(indexPath) {
				http.Error(w, "invalid path", http.StatusBadRequest)
				return
			}
			if !strings.HasSuffix(r.URL.Path, "/") {
				http.Redirect(w, r, r.URL.Path+"/", http.StatusTemporaryRedirect)
				return
			}
			http.ServeFile(w, r, indexPath)
			return
		}
		if _, err := os.Stat(full); err != nil {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, full)
	})
}

func isPathWithinRealRoot(realRoot, path string) bool {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return true // nonexistent paths fall through to 404 handling
	}
	return within(realRoot, real)
}

// isPathWithinRoot checks that if path exists and resolves through symlinks,
// its resolved location stays inside the resolved root directory.
func isPathWithinRoot(root, path string) bool {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return true // nonexistent paths fall through to 404 handling
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	return within(realRoot, real)
}

// within reports whether path stays inside dir (both already resolved).
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// ValidateUIDir reports whether dir can serve as the UI root: it must exist and
// be a directory. Called at startup so a typo in api.ui_dir fails loudly
// instead of leaving /ui/ quietly empty.
func ValidateUIDir(dir string) error {
	if dir == "" {
		return nil
	}
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return ErrUIDirNotDirectory
	}
	return nil
}
