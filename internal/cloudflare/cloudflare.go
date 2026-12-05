// Package cloudflare checks, read-only, that an API token can do what LXC
// UI's first boot will ask of it.
//
// Every call goes through the hybrid-only TLS client. The token is sent
// only in the Authorization header and never appears in an error.
package cloudflare

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
)

// DefaultBase is the Cloudflare API.
const DefaultBase = "https://api.cloudflare.com/client/v4"

// Client talks to the API.
type Client struct {
	Base  string
	HTTP  *http.Client
	token string
}

// New returns a client for token.
func New(token string) *Client {
	return &Client{Base: DefaultBase, HTTP: pqtls.Client(30 * time.Second), token: token}
}

// Result is what the probe found.
type Result struct {
	ZoneName  string
	ZoneID    string
	AccountID string
}

type envelope struct {
	Success bool            `json:"success"`
	Errors  []apiError      `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ErrToken means the API refused the token.
var ErrToken = errors.New("the token was refused")

func (c *Client) get(ctx context.Context, path string, q url.Values, out any) error {
	u := c.Base + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, scrub(err, c.token))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("GET %s: HTTP %d, not JSON", path, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || !env.Success {
		msgs := make([]string, 0, len(env.Errors))
		for _, e := range env.Errors {
			msgs = append(msgs, fmt.Sprintf("%d %s", e.Code, e.Message))
		}
		detail := strings.Join(msgs, "; ")
		if detail == "" {
			detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return fmt.Errorf("GET %s: %w: %s", path, ErrToken, detail)
		}
		return fmt.Errorf("GET %s: %s", path, detail)
	}
	if out != nil {
		if err := json.Unmarshal(env.Result, out); err != nil {
			return fmt.Errorf("GET %s: unexpected result: %v", path, err)
		}
	}
	return nil
}

// scrub removes the token from an error's text, should a library ever echo
// a header back.
func scrub(err error, token string) error {
	if token == "" || !strings.Contains(err.Error(), token) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), token, "(secret)"))
}

type zone struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Account struct {
		ID string `json:"id"`
	} `json:"account"`
}

// Check finds the zone that holds hostname and confirms the token can read
// its DNS records, the account's tunnels, Access applications and Zero Trust
// organization, and that hostname has no DNS record yet. Edit rights can only
// be proved by writing, so a missing edit right still surfaces at first boot.
func (c *Client) Check(ctx context.Context, hostname string) (*Result, []error) {
	var errs []error
	z, err := c.findZone(ctx, hostname)
	if err != nil {
		return nil, []error{err}
	}
	r := &Result{ZoneName: z.Name, ZoneID: z.ID, AccountID: z.Account.ID}

	var recs []struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	if err := c.get(ctx, "/zones/"+url.PathEscape(z.ID)+"/dns_records", url.Values{"name": {hostname}}, &recs); err != nil {
		errs = append(errs, fmt.Errorf("cannot read DNS records of %s: %w", z.Name, err))
	} else if len(recs) > 0 {
		errs = append(errs, fmt.Errorf("%s already has a %s record; LXC UI creates its own, so pick an unused name or delete the record", hostname, recs[0].Type))
	}
	acct := "/accounts/" + url.PathEscape(z.Account.ID)
	for _, chk := range []struct{ path, what string }{
		{acct + "/cfd_tunnel", "Cloudflare Tunnels (Account - Cloudflare Tunnel Edit)"},
		{acct + "/access/apps", "Access applications (Access: Apps and Policies Edit)"},
		{acct + "/access/organizations", "the Zero Trust organization (Access: Organizations, Identity Providers, and Groups Read; Zero Trust must be set up on the account)"},
	} {
		q := url.Values{}
		if !strings.HasSuffix(chk.path, "organizations") {
			q.Set("per_page", "5")
		}
		if err := c.get(ctx, chk.path, q, nil); err != nil {
			errs = append(errs, fmt.Errorf("cannot read %s: %w", chk.what, err))
		}
	}
	return r, errs
}

// findZone tries hostname's parent names, longest first, so a host in a
// delegated subzone finds that subzone.
func (c *Client) findZone(ctx context.Context, hostname string) (*zone, error) {
	labels := strings.Split(hostname, ".")
	for i := 1; len(labels)-i >= 2; i++ {
		name := strings.Join(labels[i:], ".")
		var zs []zone
		if err := c.get(ctx, "/zones", url.Values{"name": {name}}, &zs); err != nil {
			return nil, fmt.Errorf("cannot list zones: %w", err)
		}
		for _, z := range zs {
			if z.Name == name {
				if z.Status != "active" {
					return nil, fmt.Errorf("zone %s is %s, not active", name, z.Status)
				}
				return &z, nil
			}
		}
	}
	return nil, fmt.Errorf("no zone for %s is visible to this token (Zone - Zone Read, on the zone that holds it)", hostname)
}
