// Package model contains the records shared by the harvesting stages.
package model

import "time"

// Candidate is a hostname discovered by certificate transparency and retained
// through the DNS probing stage. Resolved addresses deliberately do not belong
// in this record because DNS answers expire independently of the harvest.
type Candidate struct {
	Hostname   string      `json:"hostname"`
	Origin     string      `json:"origin"`
	CtEvidence *CtEvidence `json:"ct_evidence,omitempty"`
}

// CtEvidence is a compact reference to the certificate that produced a
// candidate hostname.
type CtEvidence struct {
	LogURL       string    `json:"log_url"`
	EntryIndex   uint64    `json:"entry_index"`
	SCTTimestamp time.Time `json:"sct_timestamp,omitempty"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
}
