// ABOUTME: Table tests for the server/activate admissibility rules — every
// ABOUTME: row of the spec's PSK-category table plus the verdict ordering.
package session

import "testing"

func acts(a ...Activity) []Activity { return a }

func TestAllowedActivities_SpecTable(t *testing.T) {
	cases := []struct {
		name     string
		psk      PSKCategory
		acts     []Activity
		unpaired bool
		want     bool
	}{
		// Long-term PSK: [] or ['playback'].
		{"longterm empty", PSKLongTerm, acts(), false, true},
		{"longterm playback", PSKLongTerm, acts(ActivityPlayback), false, true},
		{"longterm pairing", PSKLongTerm, acts(ActivityPairing), false, false},
		{"longterm pairing+playback", PSKLongTerm, acts(ActivityPairing, ActivityPlayback), false, false},
		// Pairing PSK and Sentinel: [], ['pairing'], and with unpaired access
		// ['playback'] or ['playback', 'pairing'].
		{"pairingpsk pairing", PSKPairing, acts(ActivityPairing), false, true},
		{"pairingpsk empty", PSKPairing, acts(), false, true},
		{"pairingpsk playback unpaired-off", PSKPairing, acts(ActivityPlayback), false, false},
		{"pairingpsk playback+pairing unpaired-on", PSKPairing, acts(ActivityPlayback, ActivityPairing), true, true},
		{"sentinel empty", PSKSentinel, acts(), false, true},
		{"sentinel pairing", PSKSentinel, acts(ActivityPairing), false, true},
		{"sentinel playback unpaired-on", PSKSentinel, acts(ActivityPlayback), true, true},
		{"sentinel playback unpaired-off", PSKSentinel, acts(ActivityPlayback), false, false},
		{"sentinel playback+pairing unpaired-on", PSKSentinel, acts(ActivityPlayback, ActivityPairing), true, true},
		{"sentinel playback+pairing unpaired-off", PSKSentinel, acts(ActivityPlayback, ActivityPairing), false, false},
		// Structural rules.
		{"duplicate activity", PSKLongTerm, acts(ActivityPlayback, ActivityPlayback), false, false},
		{"unknown activity", PSKLongTerm, []Activity{"streaming"}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := AllowedActivities(tc.psk, tc.acts, tc.unpaired); got != tc.want {
				t.Errorf("AllowedActivities(%v, %v, unpaired=%v) = %v, want %v",
					tc.psk, tc.acts, tc.unpaired, got, tc.want)
			}
		})
	}
}

func TestPlaybackCapable(t *testing.T) {
	// Long-term PSK with no activity declared: extending with playback is
	// allowed, so the connection may carry roles even without 'playback'.
	if !PlaybackCapable(PSKLongTerm, acts(), false) {
		t.Error("idle long-term connection should be playback-capable")
	}
	// A long-term connection that is pairing is not.
	if PlaybackCapable(PSKLongTerm, acts(ActivityPairing), false) {
		t.Error("long-term pairing connection must not be playback-capable")
	}
	// Pairing PSK without unpaired access is not playback-capable.
	if PlaybackCapable(PSKPairing, acts(ActivityPairing), false) {
		t.Error("pairing-psk connection without unpaired access must not be playback-capable")
	}
	// Sentinel without unpaired access is not playback-capable.
	if PlaybackCapable(PSKSentinel, acts(), false) {
		t.Error("sentinel connection without unpaired access must not be playback-capable")
	}
	if !PlaybackCapable(PSKSentinel, acts(), true) {
		t.Error("sentinel connection with unpaired access should be playback-capable")
	}
}

func pair(m string) *ActivatePairing { return &ActivatePairing{Method: m} }

func roles(r ...string) *[]string { s := append([]string{}, r...); return &s }

func TestJudgeActivate_VerdictRules(t *testing.T) {
	cases := []struct {
		name    string
		psk     PSKCategory
		act     ServerActivate
		state   ClientAdmissionState
		wantOK  bool
		goodbye GoodbyeReason
		abort   PairAbortReason
	}{
		{
			name:   "unpaired playback admitted",
			psk:    PSKSentinel,
			act:    ServerActivate{Activities: acts(ActivityPlayback), ActiveRoles: roles("player@v1")},
			state:  ClientAdmissionState{UnpairedAccessEnabled: true},
			wantOK: true,
		},
		{
			// Rule 1 beats rule 2: enabling unpaired access would admit it.
			name:    "sentinel playback without unpaired access -> pairing_required",
			psk:     PSKSentinel,
			act:     ServerActivate{Activities: acts(ActivityPlayback), ActiveRoles: roles()},
			state:   ClientAdmissionState{UnpairedAccessEnabled: false},
			goodbye: GoodbyePairingRequired,
		},
		{
			// Rule 2: pairing on a long-term session is never admissible.
			name:    "longterm pairing -> unauthorized",
			psk:     PSKLongTerm,
			act:     ServerActivate{Activities: acts(ActivityPairing), ActiveRoles: roles(), Pairing: pair("static_pairing_code")},
			state:   ClientAdmissionState{OfferedPairMethods: []string{"static_pairing_code"}},
			goodbye: GoodbyeUnauthorized,
		},
		{
			// Rule 1: roles on an unpaired connection without unpaired access.
			name:    "roles on pairing-psk connection -> pairing_required",
			psk:     PSKPairing,
			act:     ServerActivate{Activities: acts(ActivityPairing), ActiveRoles: roles("player@v1"), Pairing: pair("pairing_psk")},
			state:   ClientAdmissionState{OfferedPairMethods: []string{"pairing_psk"}},
			goodbye: GoodbyePairingRequired,
		},
		{
			name:   "pairing-psk pairing with matching method",
			psk:    PSKPairing,
			act:    ServerActivate{Activities: acts(ActivityPairing), ActiveRoles: roles(), Pairing: pair("pairing_psk")},
			state:  ClientAdmissionState{OfferedPairMethods: []string{"pairing_psk"}},
			wantOK: true,
		},
		{
			// Rule 3: pairing_psk method on a non-pairing PSK.
			name:  "sentinel pairing with pairing_psk method -> method_not_supported",
			psk:   PSKSentinel,
			act:   ServerActivate{Activities: acts(ActivityPairing), ActiveRoles: roles(), Pairing: pair("pairing_psk")},
			state: ClientAdmissionState{OfferedPairMethods: []string{"pairing_psk", "static_pairing_code"}},
			abort: PairAbortMethodNotSupported,
		},
		{
			// Rule 3: method the client did not offer.
			name:  "pairing with unoffered method -> method_not_supported",
			psk:   PSKSentinel,
			act:   ServerActivate{Activities: acts(ActivityPairing), ActiveRoles: roles(), Pairing: pair("dynamic_pairing_code")},
			state: ClientAdmissionState{OfferedPairMethods: []string{"static_pairing_code"}},
			abort: PairAbortMethodNotSupported,
		},
		{
			// Rule 3: pairing without a selected method.
			name:  "pairing without selected method -> method_not_supported",
			psk:   PSKSentinel,
			act:   ServerActivate{Activities: acts(ActivityPairing), ActiveRoles: roles()},
			state: ClientAdmissionState{OfferedPairMethods: []string{"static_pairing_code"}},
			abort: PairAbortMethodNotSupported,
		},
		{
			// A pairing object without 'pairing' is ignored.
			name:   "pairing object without pairing activity is ignored",
			psk:    PSKLongTerm,
			act:    ServerActivate{Activities: acts(ActivityPlayback), ActiveRoles: roles(), Pairing: pair("static_pairing_code")},
			state:  ClientAdmissionState{},
			wantOK: true,
		},
		{
			// Omitted active_roles persists previous roles — still needs
			// playback capability.
			name:    "persisted roles on pairing psk -> pairing_required",
			psk:     PSKPairing,
			act:     ServerActivate{Activities: acts(ActivityPairing), Pairing: pair("pairing_psk")},
			state:   ClientAdmissionState{OfferedPairMethods: []string{"pairing_psk"}, ActiveRolesInEffect: []string{"player@v1"}},
			goodbye: GoodbyePairingRequired,
		},
		{
			name:   "longterm idle with roles (playback-capable)",
			psk:    PSKLongTerm,
			act:    ServerActivate{Activities: acts(), ActiveRoles: roles("player@v1")},
			state:  ClientAdmissionState{},
			wantOK: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := JudgeActivate(tc.psk, tc.act, tc.state)
			if v.OK != tc.wantOK || v.Goodbye != tc.goodbye || v.PairAbort != tc.abort {
				t.Errorf("JudgeActivate = %+v, want ok=%v goodbye=%q abort=%q",
					v, tc.wantOK, tc.goodbye, tc.abort)
			}
		})
	}
}
