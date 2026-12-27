package rmm

// The HTTP proxy Chocolatey uses on the devices of a policy (docs/api/rmm.md, "Chocolatey proxy"): an address and a
// port in the policy's third_party section. The agent (0.1.50 and later) gets them as chocolatey.proxy in its policy
// and names the proxy in each Chocolatey command it runs, so nothing is written to the device's Chocolatey settings.

import (
	"fmt"
	"net"
	"strings"

	"kajigger/internal/httpx"
)

// ChocoProxy is third_party.proxy. A policy sets both values or neither, so the merge of several policies, which goes
// value by value, never joins the address of one with the port of another. Both empty is a setting too: no proxy, also
// where a weaker policy has one.
type ChocoProxy struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
}

func (p ChocoProxy) set() bool { return p.Address != "" && p.Port != 0 }

// validProxyAddress accepts a host name or an IP address and nothing else: no scheme, port, path, or credentials, and
// nothing a command line could read as an option.
func validProxyAddress(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	// 10.0.0.300 has the form of a host name, but whoever typed it meant an address.
	last := s[strings.LastIndexByte(s, '.')+1:]
	return validHostName(s) && !allDigitsAndDots(last)
}

func (p ChocoProxy) validate() error {
	const what = "Third-party updates, proxy: "
	switch {
	case p.Address == "" && p.Port == 0:
		return nil
	case p.Address == "":
		return httpx.BadRequest(what + "enter the address too, or leave both the address and the port empty")
	case !validProxyAddress(p.Address):
		return httpx.BadRequest(what + "the address must be a host name or an IP address alone, without http://, a port, or a user name")
	case p.Port == 0:
		return httpx.BadRequest(what + "enter the port too, or leave both the address and the port empty")
	case p.Port < 1 || p.Port > 65535:
		return httpx.BadRequest(what + fmt.Sprintf("the port must be 1 to 65535, not %d", p.Port))
	}
	return nil
}

// chocoProxyError is in the error of a job that Chocolatey's proxy stopped, for example "Chocolatey could not reach the
// proxy 10.0.0.5:8080, set in this device's policy (exit code 1)" (agent 0.1.50 and later). Chocolatey itself only says
// that it did not find the package, or that the package's script failed.
const chocoProxyError = ", set in this device's policy"

// blameChocoProxy gives the packages of a failed update run the proxy as their reason where Chocolatey's own words come
// from it: a package it did not find, or a script whose download failed (exit code 404).
func blameChocoProxy(failures map[string]string, jobErr string) {
	if !strings.Contains(jobErr, chocoProxyError) {
		return
	}
	for pkg, msg := range failures {
		if strings.HasPrefix(msg, "Exit code 404: ") || strings.Contains(msg, "not found with the source(s) listed") {
			failures[pkg] = clipText(jobErr, 500)
		}
	}
}

// chocolateySection is the agent's chocolatey section, or nil when the policy sets no proxy: a policy without one is
// then sent exactly as before.
func (p ChocoProxy) chocolateySection() map[string]any {
	if !p.set() {
		return nil
	}
	return map[string]any{"proxy": map[string]any{"address": p.Address, "port": p.Port}}
}
