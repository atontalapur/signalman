package sigma

import (
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/atontalapur/signalman/internal/event"
)

const shippedTaxonomy = "../../config/taxonomy"

func shippedTax(t *testing.T) *Taxonomy {
	t.Helper()
	tax, err := LoadTaxonomy(shippedTaxonomy)
	if err != nil {
		t.Fatal(err)
	}
	return tax
}

// matchTexts is an entry's criterion as sorted strings: one for a scalar,
// one per member for a list.
func matchTexts(v event.Value) []string {
	vals := []event.Value{v}
	if v.Kind == event.KindList {
		vals = v.L
	}
	out := make([]string, 0, len(vals))
	for _, x := range vals {
		s, _ := x.Text()
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// TestShippedTaxonomyFieldNamesDoNotCollideOnCase guards the normalizer.
// It renames an incoming field to the taxonomy's spelling ignoring case, so
// two taxonomy names that differ only in case would send one of them to the
// other's spelling and every rule reading it would go silent.
func TestShippedTaxonomyFieldNamesDoNotCollideOnCase(t *testing.T) {
	seen := map[string]string{}
	for _, name := range shippedTax(t).FieldNames() {
		low := strings.ToLower(name)
		if prev, dup := seen[low]; dup {
			t.Errorf("taxonomy names %q and %q differ only in case", prev, name)
		}
		seen[low] = name
	}
}

// TestCorpusRuleFieldsSurviveTheNormalizer covers the names the test above
// cannot see: a field a rule reads that no entry lists. If it differs only
// in case from a taxonomy name, the normalizer renames the event's field
// away from the spelling the rule reads.
func TestCorpusRuleFieldsSurviveTheNormalizer(t *testing.T) {
	if testing.Short() {
		t.Skip("corpus acceptance is not a short test")
	}
	if _, err := os.Stat("../../corpora/sigmahq/rules"); err != nil {
		t.Skip("SigmaHQ corpus not vendored")
	}
	tax := shippedTax(t)
	canon := map[string]string{}
	for _, name := range tax.FieldNames() {
		canon[strings.ToLower(name)] = name
	}
	for _, tree := range []string{"rules", "rules-emerging-threats", "rules-threat-hunting", "rules-compliance"} {
		rs, _, err := LoadRuleSet(filepath.Join("../../corpora/sigmahq", tree), tax)
		if err != nil {
			t.Fatal(err)
		}
		for i := range rs.Rules {
			for _, f := range rs.Rules[i].Fields {
				if c, ok := canon[strings.ToLower(f)]; ok && c != f {
					t.Errorf("%s reads %q, which the normalizer spells %q", rs.Rules[i].Path, f, c)
				}
			}
		}
	}
}

// thorConfig is the part of SigmaHQ's tests/thor.yml this test reads. That
// file is what SigmaHQ's own regression runner binds logsources with, so it
// is the reference a Windows entry here is checked against.
type thorConfig struct {
	LogSources map[string]struct {
		Category   string         `yaml:"category"`
		Product    string         `yaml:"product"`
		Service    string         `yaml:"service"`
		Conditions map[string]any `yaml:"conditions"`
		Sources    []string       `yaml:"sources"`
		Rewrite    struct {
			Service string `yaml:"service"`
		} `yaml:"rewrite"`
	} `yaml:"logsources"`
}

// TestShippedTaxonomyAgreesWithSigmaHQ checks every Windows entry that
// SigmaHQ's THOR config also binds: the channels must be the same set, and
// for a category the event ids must be the same set. An entry asserting a
// channel or an event id nobody checked binds rules to the wrong events and
// reports nothing, which is the failure the taxonomy exists to prevent.
func TestShippedTaxonomyAgreesWithSigmaHQ(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("../../corpora/sigmahq", "tests", "thor.yml"))
	if err != nil {
		t.Skip("SigmaHQ corpus not vendored")
	}
	var thor thorConfig
	if err := yaml.Unmarshal(b, &thor); err != nil {
		t.Fatal(err)
	}
	const prefix = "WinEventLog:"
	channels := map[string][]string{} // service -> channels
	for _, ls := range thor.LogSources {
		if ls.Product != "windows" || ls.Service == "" || ls.Category != "" {
			continue
		}
		for _, s := range ls.Sources {
			channels[ls.Service] = append(channels[ls.Service], strings.TrimPrefix(s, prefix))
		}
		sort.Strings(channels[ls.Service])
	}
	ids := map[string][]string{}   // category -> event ids
	service := map[string]string{} // category -> service it rewrites to
	narrowed := map[string]bool{}  // category has a condition besides EventID
	for _, ls := range thor.LogSources {
		if ls.Product != "windows" || ls.Category == "" || ls.Rewrite.Service == "security" {
			continue
		}
		service[ls.Category] = ls.Rewrite.Service
		for k, v := range ls.Conditions {
			if k != "EventID" {
				narrowed[ls.Category] = true
				continue
			}
			val, err := toValue(v)
			if err != nil {
				t.Fatalf("thor %s: %v", ls.Category, err)
			}
			s, _ := val.Text()
			if !slices.Contains(ids[ls.Category], s) {
				ids[ls.Category] = append(ids[ls.Category], s)
			}
		}
		sort.Strings(ids[ls.Category])
	}

	tax := shippedTax(t)
	checked := 0
	for i := range tax.entries {
		e := &tax.entries[i]
		ls := e.LogSource
		if ls.Product != "windows" {
			continue
		}
		var wantChannels, wantIDs []string
		switch {
		case ls.Category != "" && ls.Service == "":
			if _, ok := service[ls.Category]; !ok {
				continue
			}
			wantChannels = channels[service[ls.Category]]
			wantIDs = ids[ls.Category]
		case ls.Category == "" && ls.Service != "":
			if _, ok := channels[ls.Service]; !ok {
				continue
			}
			wantChannels = channels[ls.Service]
		default:
			continue
		}
		checked++
		if got := matchTexts(e.Match["channel"]); strings.Join(got, "|") != strings.Join(wantChannels, "|") {
			t.Errorf("%s: channel %q, SigmaHQ binds %q", e.Path, got, wantChannels)
		}
		if wantIDs == nil {
			continue
		}
		if got := matchTexts(e.Match["event_id"]); strings.Join(got, "|") != strings.Join(wantIDs, "|") {
			t.Errorf("%s: event_id %q, SigmaHQ binds %q", e.Path, got, wantIDs)
		}
		if narrowed[ls.Category] && len(e.Match) <= 2 {
			t.Errorf("%s: SigmaHQ narrows %s by more than the event id, this entry does not", e.Path, ls.Category)
		}
	}
	if checked == 0 {
		t.Fatal("no entry was checked against SigmaHQ")
	}
	t.Logf("%d Windows entries agree with SigmaHQ's THOR config", checked)
}

// extraCriteria is what a category tests besides the channel and event id.
var extraCriteria = map[string]map[string][]string{
	"registry_add":    {"EventType": {"CreateKey"}},
	"registry_delete": {"EventType": {"DeleteKey", "DeleteValue"}},
}

// TestShippedTaxonomyBindings pins what each added logsource binds to. The
// expected values come from SigmaHQ's THOR config and logsource guides at
// the pinned corpus commit, written out here so the check also runs in CI,
// where the corpus is absent.
func TestShippedTaxonomyBindings(t *testing.T) {
	const sysmon = "Microsoft-Windows-Sysmon/Operational"
	powershell := []string{"Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"}
	cases := []struct {
		ls      LogSource
		channel []string
		eventID []string
		renames map[string]string
	}{
		{LogSource{Product: "windows", Category: "registry_set"}, []string{sysmon}, []string{"13"},
			map[string]string{"EventID": "event_id", "Channel": "channel", "TargetObject": "TargetObject"}},
		{LogSource{Product: "windows", Category: "file_event"}, []string{sysmon}, []string{"11"},
			map[string]string{"EventID": "event_id", "Channel": "channel", "TargetFilename": "TargetFilename"}},
		{LogSource{Product: "windows", Category: "ps_script"}, powershell, []string{"4104"},
			map[string]string{"EventID": "event_id", "Channel": "channel", "ScriptBlockText": "ScriptBlockText"}},
		{LogSource{Product: "windows", Service: "security"}, []string{"Security"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel", "SubjectUserName": "SubjectUserName"}},
		{LogSource{Product: "windows", Category: "image_load"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"7"},
			map[string]string{"EventID": "event_id", "Channel": "channel", "ImageLoaded": "ImageLoaded"}},
		{LogSource{Product: "windows", Service: "system"}, []string{"System"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel", "Provider_Name": "Provider_Name"}},
		{LogSource{Product: "windows", Category: "registry_event"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"12", "13", "14"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "ps_module"}, []string{"Microsoft-Windows-PowerShell/Operational", "PowerShellCore/Operational"}, []string{"4103"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "application"}, []string{"Application"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "process_access"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"10"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "dns_query"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"22"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "pipe_created"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"17", "18"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "create_remote_thread"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"8"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "file_delete"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"23"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "ps_classic_start"}, []string{"Windows PowerShell"}, []string{"400"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "driver_load"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"6"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "registry_delete"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"12"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "create_stream_hash"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"15"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "registry_add"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"12"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "wmi_event"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"19", "20", "21"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "file_change"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"2"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "file_executable_detected"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"29"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "ps_classic_provider_start"}, []string{"Windows PowerShell"}, []string{"600"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "process_tampering"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"25"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "raw_access_thread"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"9"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "sysmon_error"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"255"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Category: "sysmon_status"}, []string{"Microsoft-Windows-Sysmon/Operational"}, []string{"16", "4"},
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "windefend"}, []string{"Microsoft-Windows-Windows Defender/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel", "NewValue": "New Value", "ThreatName": "Threat Name", "ProcessName": "Process Name"}},
		{LogSource{Product: "windows", Service: "appxdeployment-server"}, []string{"Microsoft-Windows-AppXDeploymentServer/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "codeintegrity-operational"}, []string{"Microsoft-Windows-CodeIntegrity/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "firewall-as"}, []string{"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "msexchange-management"}, []string{"MSExchange Management"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "bits-client"}, []string{"Microsoft-Windows-Bits-Client/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "dns-client"}, []string{"Microsoft-Windows-DNS Client Events/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "iis-configuration"}, []string{"Microsoft-IIS-Configuration/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "taskscheduler"}, []string{"Microsoft-Windows-TaskScheduler/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "sysmon"}, []string{"Microsoft-Windows-Sysmon/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "ntlm"}, []string{"Microsoft-Windows-NTLM/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "powershell-classic"}, []string{"Windows PowerShell"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "applocker"}, []string{"Microsoft-Windows-AppLocker/EXE and DLL", "Microsoft-Windows-AppLocker/MSI and Script", "Microsoft-Windows-AppLocker/Packaged app-Deployment", "Microsoft-Windows-AppLocker/Packaged app-Execution"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "security-mitigations"}, []string{"Microsoft-Windows-Security-Mitigations/Kernel Mode", "Microsoft-Windows-Security-Mitigations/User Mode"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "wmi"}, []string{"Microsoft-Windows-WMI-Activity/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "appmodel-runtime"}, []string{"Microsoft-Windows-AppModel-Runtime/Admin"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "appxpackaging-om"}, []string{"Microsoft-Windows-AppxPackaging/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "capi2"}, []string{"Microsoft-Windows-CAPI2/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "certificateservicesclient-lifecycle-system"}, []string{"Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "diagnosis-scripted"}, []string{"Microsoft-Windows-Diagnosis-Scripted/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "ldap"}, []string{"Microsoft-Windows-LDAP-Client/Debug"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "lsa-server"}, []string{"Microsoft-Windows-LSA/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "openssh"}, []string{"OpenSSH/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "shell-core"}, []string{"Microsoft-Windows-Shell-Core/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "smbclient-security"}, []string{"Microsoft-Windows-SmbClient/Security"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "smbserver-connectivity"}, []string{"Microsoft-Windows-SMBServer/Connectivity"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "terminalservices-localsessionmanager"}, []string{"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "printservice-admin"}, []string{"Microsoft-Windows-PrintService/Admin"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "printservice-operational"}, []string{"Microsoft-Windows-PrintService/Operational"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Product: "windows", Service: "smbclient-connectivity"}, []string{"Microsoft-Windows-SmbClient/Connectivity"}, nil,
			map[string]string{"EventID": "event_id", "Channel": "channel"}},
		{LogSource{Category: "antivirus"}, []string{"Microsoft-Windows-Windows Defender/Operational"}, []string{"1006", "1007", "1008", "1009", "1010", "1011", "1012", "1017", "1018", "1019", "1115", "1116"},
			map[string]string{"EventID": "event_id", "Channel": "channel", "Signature": "Threat Name", "Filename": "Path"}},
	}
	tax := shippedTax(t)
	for _, c := range cases {
		e, ok := tax.Resolve(c.ls)
		if !ok {
			t.Errorf("%s: no entry", c.ls)
			continue
		}
		if got := matchTexts(e.Match["channel"]); strings.Join(got, "|") != strings.Join(c.channel, "|") {
			t.Errorf("%s: channel %q, want %q", c.ls, got, c.channel)
		}
		var gotIDs []string
		if v, ok := e.Match["event_id"]; ok {
			gotIDs = matchTexts(v)
		}
		if strings.Join(gotIDs, "|") != strings.Join(c.eventID, "|") {
			t.Errorf("%s: event_id %q, want %q", c.ls, gotIDs, c.eventID)
		}
		// Any criterion besides the channel and the event id is pinned too:
		// without EventType, registry_add and registry_delete would each
		// take every Sysmon 12 event.
		want := extraCriteria[c.ls.Category]
		for k, v := range e.Match {
			if k == "channel" || k == "event_id" {
				continue
			}
			if got := matchTexts(v); strings.Join(got, "|") != strings.Join(want[k], "|") {
				t.Errorf("%s: criterion %s is %q, want %q", c.ls, k, got, want[k])
			}
		}
		for k := range want {
			if _, ok := e.Match[k]; !ok {
				t.Errorf("%s: criterion %s is missing", c.ls, k)
			}
		}
		for from, to := range c.renames {
			if e.Fields[from] != to {
				t.Errorf("%s: field %s maps to %q, want %q", c.ls, from, e.Fields[from], to)
			}
		}
	}
}
