package network

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type PublicIPInfo struct {
	IP      string
	Country string
}

func (p *PublicIPInfo) String() string {
	if p == nil || p.IP == "" {
		return "Unavailable"
	}
	if p.Country != "" {
		return fmt.Sprintf("%s (%s)", p.IP, p.Country)
	}
	return p.IP
}

// GetPublicIP returns the public egress IP and location code with a strict 1.5s timeout.
// Queries domain-based trace first so Fake-IP TUN VPN egress is reflected accurately.
func GetPublicIP() (*PublicIPInfo, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	client := &http.Client{
		Timeout: 1500 * time.Millisecond,
	}

	parseTrace := func(body []byte) *PublicIPInfo {
		lines := strings.Split(string(body), "\n")
		var ip, loc string
		for _, line := range lines {
			if strings.HasPrefix(line, "ip=") {
				ip = strings.TrimSpace(strings.TrimPrefix(line, "ip="))
			} else if strings.HasPrefix(line, "loc=") {
				loc = strings.TrimSpace(strings.TrimPrefix(line, "loc="))
			}
		}
		if ip != "" {
			return &PublicIPInfo{IP: ip, Country: loc}
		}
		return nil
	}

	fetchTrace := func(traceURL string) *PublicIPInfo {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
		if err != nil {
			return nil
		}
		req.Header.Set("User-Agent", "smartnet")
		resp, err := client.Do(req)
		if err != nil {
			return nil
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return parseTrace(body)
	}

	// 1. Domain-based Cloudflare trace (goes through SmartNet DNS / Fake-IP TUN / VPN when active)
	if info := fetchTrace("https://cloudflare.com/cdn-cgi/trace"); info != nil {
		return info, nil
	}

	// 2. Fallback to ipify.org
	if req2, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil); err == nil {
		req2.Header.Set("User-Agent", "smartnet")
		if resp, err := client.Do(req2); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			status := resp.StatusCode
			_ = resp.Body.Close()
			if status == http.StatusOK {
				if ip := strings.TrimSpace(string(body)); ip != "" {
					return &PublicIPInfo{IP: ip}, nil
				}
			}
		}
	}

	// 3. Direct IP Cloudflare trace fallback
	if info := fetchTrace("https://1.1.1.1/cdn-cgi/trace"); info != nil {
		return info, nil
	}

	return nil, fmt.Errorf("unable to determine public IP")
}
