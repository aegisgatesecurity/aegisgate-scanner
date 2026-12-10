// SPDX-License-Identifier: Apache-2.0

package ioc

import "strings"

// mapIOCType is the label-driven vocabulary mapping from feed type labels to
// canonical scanner IOC types. The mapping is deliberately conservative:
//
//   - Feed labels that already use scanner vocabulary pass through unchanged
//     (sha256, md5, url, uri_string, string, http_header, file_name,
//     file_path, account_name, docker_image, favicon_mmh3, port, user_agent,
//     ipv6, ip_address, domain, url_path, ...).
//   - Feed labels that use a different vocabulary for the same concept are
//     translated to the scanner equivalent (e.g. zeek "Intel::ADDR" ->
//     "infrastructure_ip", IC3 "IP Address" -> "ip_address").
//   - Unknown labels pass through as-is (trimmed); the founder adjudicates
//     whether a new canonical type is warranted.
//
// The mapping is label-driven ONLY: a value is never re-typed from its shape.
// A row labelled "ipv4" whose value is actually a CIDR (92.255.57.0/24, seen
// in the 2026-12-08 ThreatDefence snapshot) keeps its label so the mislabel
// stays visible for adjudication instead of being silently re-typed.
func mapIOCType(label string) string {
	switch strings.TrimSpace(label) {
	case "":
		return ""
	case "ipv4", "Intel::ADDR", "IP Address":
		return "infrastructure_ip"
	case "ipv6", "Intel::ADDR6":
		return "ipv6"
	case "domain", "Intel::DOMAIN", "Domain":
		return "infrastructure_domain"
	case "Intel::SUBNET":
		return "subnet"
	case "Intel::FILE_HASH":
		return "file_hash"
	case "Intel::SOFTWARE":
		return "user_agent"
	case "Intel::URL":
		return "url"
	default:
		return strings.TrimSpace(label)
	}
}
