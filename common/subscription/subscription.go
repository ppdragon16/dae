/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2025, daeuniverse Organization <dae@v2raya.org>
 */

package subscription

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/daeuniverse/dae/common"
	"github.com/daeuniverse/dae/config"
	log "github.com/daeuniverse/dae/pkg/logger"
)

type sip008 struct {
	Version        int            `json:"version"`
	Servers        []sip008Server `json:"servers"`
	BytesUsed      int64          `json:"bytes_used"`
	BytesRemaining int64          `json:"bytes_remaining"`
}

type sip008Server struct {
	Id         string `json:"id"`
	Remarks    string `json:"remarks"`
	Server     string `json:"server"`
	ServerPort int    `json:"server_port"`
	Password   string `json:"password"`
	Method     string `json:"method"`
	Plugin     string `json:"plugin"`
	PluginOpts string `json:"plugin_opts"`
}

func ResolveSubscriptionAsBase64(b []byte) (nodes []string) {
	log.Traceln("Try to resolve as base64")

	// base64 decode
	raw, e := common.Base64StdDecode(string(b))
	if e != nil {
		raw, _ = common.Base64UrlDecode(string(b))
	}

	// Simply check and preprocess.
	lines := strings.SplitSeq(raw, "\n")
	for line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		protocol, suffix, _ := strings.Cut(line, "://")
		if len(protocol) == 0 || len(suffix) == 0 {
			continue
		}
		nodes = append(nodes, line)
	}
	return nodes
}

func ResolveSubscriptionAsSIP008(b []byte) (nodes []string, err error) {
	log.Traceln("Try to resolve as sip008")

	var sip sip008
	err = json.Unmarshal(b, &sip)
	if err != nil {
		return nil, fmt.Errorf("failed to unmarshal json to sip008")
	}
	if sip.Version != 1 || sip.Servers == nil {
		return nil, fmt.Errorf("does not seems like a standard sip008 subscription")
	}
	for _, server := range sip.Servers {
		query := make(url.Values)
		if server.Plugin != "" {
			plugin := server.Plugin
			if server.PluginOpts != "" {
				plugin += ";" + server.PluginOpts
			}
			query.Set("plugin", plugin)
		}
		u := url.URL{
			Scheme:   "ss",
			User:     url.UserPassword(server.Method, server.Password),
			Host:     net.JoinHostPort(server.Server, strconv.Itoa(server.ServerPort)),
			RawQuery: query.Encode(),
			Fragment: server.Remarks,
		}
		nodes = append(nodes, u.String())
	}
	return nodes, nil
}

// maxSubscriptionSize caps how much of a subscription dae reads. It is a
// variable so tests can shrink it. Port of kdae 1e4e47cf, adapted: this fork had
// no cap at all, so an oversized (or hostile) subscription was read into memory
// without bound instead of failing to parse a truncated body.
var maxSubscriptionSize int64 = 10 << 20 // 10 MiB

// readAllCapped reads at most maxSubscriptionSize bytes. One byte past the cap
// is reported as an error naming the source, so an oversized subscription fails
// at the read instead of surfacing far away as "resolved to 0 nodes".
func readAllCapped(r io.Reader, source string) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxSubscriptionSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxSubscriptionSize {
		return nil, fmt.Errorf("subscription %q exceeds the %d byte limit", source, maxSubscriptionSize)
	}
	return b, nil
}

func ResolveFile(u *url.URL, configDir string) (b []byte, err error) {
	if u.Host == "" {
		return nil, fmt.Errorf("not support absolute path")
	}
	/// Relative location.
	// Make sure path is secure.
	path := filepath.Join(configDir, u.Host, u.Path)
	if err = common.EnsureFileInSubDir(path, configDir); err != nil {
		return nil, err
	}
	/// Read and resolve.
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Check file access.
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("subscription file cannot be a directory: %v", path)
	}
	if fi.Mode()&0037 > 0 {
		return nil, fmt.Errorf("permissions %04o for '%v' are too open; requires the file is NOT writable by the same group and NOT accessible by others; suggest 0640 or 0600", fi.Mode()&0777, path)
	}
	// Resolve the first line instruction.
	fReader := bufio.NewReader(f)
	b, err = fReader.Peek(1)
	if err != nil {
		return nil, err
	}
	if string(b[0]) == "@" {
		// Instruction line. But not support yet.
		_, _, err = fReader.ReadLine()
		if err != nil {
			return nil, err
		}
	}

	b, err = readAllCapped(fReader, path)
	if err != nil {
		return nil, err
	}
	return bytes.TrimSpace(b), err
}

// ResolveAllSubscriptions resolves all manual nodes and subscriptions into a
// tag->nodeList mapping. Manual nodes are added under the empty tag "".
func ResolveAllSubscriptions(client *http.Client, subscriptionDir string, nodes []string, subscriptions []string) (tagToNodeList map[string][]string) {
	return ResolveAllSubscriptionsContext(context.Background(), client, subscriptionDir, nodes, subscriptions)
}

// ResolveAllSubscriptionsContext is ResolveAllSubscriptions bound to ctx so
// reloads and shutdowns can cancel in-flight HTTP subscription fetches promptly.
// Multiple subscriptions are fetched concurrently (bounded to 8 in-flight
// requests) and merged in their declared order for deterministic output.
func ResolveAllSubscriptionsContext(ctx context.Context, client *http.Client, subscriptionDir string, nodes []string, subscriptions []string) (tagToNodeList map[string][]string) {
	if ctx == nil {
		ctx = context.Background()
	}
	tagToNodeList = make(map[string][]string)
	if len(nodes) > 0 {
		tagToNodeList[""] = append(tagToNodeList[""], nodes...)
	}
	if len(subscriptions) == 0 || ctx.Err() != nil {
		return tagToNodeList
	}
	if len(subscriptions) == 1 {
		tag, resolved, err := ResolveSubscriptionContext(ctx, client, subscriptionDir, subscriptions[0])
		if err != nil {
			log.Warnf("failed to resolve subscription %q: %v", subscriptions[0], err)
			return tagToNodeList
		}
		if len(resolved) > 0 {
			tagToNodeList[tag] = append(tagToNodeList[tag], resolved...)
		}
		return tagToNodeList
	}

	type subResult struct {
		tag   string
		nodes []string
		err   error
	}
	results := make([]subResult, len(subscriptions))
	const maxConcurrentSubs = 8
	sem := make(chan struct{}, min(len(subscriptions), maxConcurrentSubs))
	var wg sync.WaitGroup
	for i, sub := range subscriptions {
		select {
		case <-ctx.Done():
			goto done
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(idx int, rawSub string) {
			defer wg.Done()
			defer func() { <-sem }()
			if ctx.Err() != nil {
				return
			}
			tag, resolved, err := ResolveSubscriptionContext(ctx, client, subscriptionDir, rawSub)
			results[idx] = subResult{tag: tag, nodes: resolved, err: err}
		}(i, sub)
	}
done:
	wg.Wait()

	for i, r := range results {
		if r.err != nil {
			log.Warnf("failed to resolve subscription %q: %v", subscriptions[i], r.err)
			continue
		}
		if len(r.nodes) > 0 {
			tagToNodeList[r.tag] = append(tagToNodeList[r.tag], r.nodes...)
		}
	}
	return tagToNodeList
}

func ResolveSubscription(client *http.Client, subscriptionDir string, subscription string) (tag string, nodes []string, err error) {
	return ResolveSubscriptionContext(context.Background(), client, subscriptionDir, subscription)
}

func ResolveSubscriptionContext(ctx context.Context, client *http.Client, subscriptionDir string, subscription string) (tag string, nodes []string, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	/// Get tag.
	tag, subscription = common.GetTagFromLinkLikePlaintext(subscription)

	/// Parse url.
	u, err := url.Parse(subscription)
	if err != nil {
		return tag, nil, fmt.Errorf("failed to parse subscription \"%v\": %w", subscription, err)
	}
	log.Debugf("ResolveSubscription: %v", subscription)
	var (
		b    []byte
		req  *http.Request
		resp *http.Response
	)

	persistToFile := false
	tryPersistedFallback := func(reason string, cause error) ([]byte, error) {
		log.Warnf("failed to fetch/parse subscription '%s' (%s: %v), try to read from file", tag, reason, cause)
		u.Host = "persist.d/" + tag + ".sub"
		u.Path = ""
		fb, ferr := ResolveFile(u, subscriptionDir)
		if ferr != nil {
			return nil, cause
		}
		// Reading from the persisted cache: do not re-persist it below.
		persistToFile = false
		return fb, nil
	}

	switch u.Scheme {
	case "file":
		b, err = ResolveFile(u, subscriptionDir)
		if err != nil {
			return "", nil, err
		}
		goto resolve
	case "http-file", "https-file":
		if len(tag) == 0 {
			return "", nil, fmt.Errorf("tag is required for http-file/https-file subscription")
		}
		if strings.ContainsAny(tag, "/\\") || tag == "." || tag == ".." {
			return "", nil, fmt.Errorf("invalid subscription tag %q", tag)
		}
		persistToFile = true
		subscription = strings.Replace(subscription, "-file", "", 1)
	}
	req, err = http.NewRequestWithContext(ctx, "GET", subscription, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", fmt.Sprintf("dae/%v (like v2rayA/1.0 WebRequestHelper) (like v2rayN/1.0 WebRequestHelper)", config.Version))

	resp, err = client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		if persistToFile {
			b, err = tryPersistedFallback("request failed", err)
			if err != nil {
				return "", nil, err
			}
			goto resolve
		}
		return "", nil, err
	}
	func() {
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			err = fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
			return
		}
		b, err = readAllCapped(resp.Body, subscription)
	}()
	if err != nil {
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		if persistToFile {
			b, err = tryPersistedFallback("invalid HTTP response", err)
			if err != nil {
				return "", nil, err
			}
			goto resolve
		}
		return "", nil, err
	}

resolve:
	// Resolve nodes BEFORE touching the persisted cache. A subscription server
	// that is broken / returns garbage / comes back empty must NOT overwrite a
	// previously-good cached subscription: the cached nodes may still be alive
	// and forwarding fine, so clobbering persist.d/<tag>.sub would cut proxied
	// traffic until the next successful fetch.
	if nodes, err = ResolveSubscriptionAsSIP008(b); err == nil {
		log.Debugln("Resolve as sip008")
		if len(nodes) == 0 {
			err = fmt.Errorf("subscription resolved to 0 nodes")
		}
	} else {
		log.Traceln(err)
		log.Debugln("Resolve as base64")
		nodes = ResolveSubscriptionAsBase64(b)
		if len(nodes) == 0 {
			err = fmt.Errorf("subscription resolved to 0 nodes")
		} else {
			err = nil
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		if persistToFile {
			b, err = tryPersistedFallback("empty/unparseable response", err)
			if err != nil {
				return "", nil, err
			}
			goto resolve
		}
		return "", nil, err
	}

	// Only now, with a non-empty node list in hand, is it safe to persist the
	// fetched payload over the previous cached copy.
	if persistToFile {
		persistDir := filepath.Join(subscriptionDir, "persist.d")
		if _, err := os.Stat(persistDir); os.IsNotExist(err) {
			if err := os.MkdirAll(persistDir, 0700); err != nil {
				return "", nil, err
			}
		}

		path := filepath.Join(persistDir, tag+".sub")
		if err := common.EnsureFileInSubDir(path, persistDir); err != nil {
			return "", nil, fmt.Errorf("subscription persist path escapes persist.d: %w", err)
		}
		if err := writeFileAtomic(persistDir, path, b, 0600); err != nil {
			return "", nil, err
		}
	}
	return tag, nodes, nil
}

func writeFileAtomic(dir, dst string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(dir, ".sub-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
