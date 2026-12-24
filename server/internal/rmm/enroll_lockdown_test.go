package rmm

import "testing"

func TestTellingSerial(t *testing.T) {
	for in, want := range map[string]string{
		" PF3ABC12 ": "pf3abc12", "5CG0123456": "5cg0123456", "MXL0000001": "mxl0000001", "1234-5679-0000": "1234-5679-0000",
		"": "", "To be filled by O.E.M.": "", "To Be Filled By OEM": "", "Default string": "", "System Serial Number": "", "None": "", "N/A": "", "0": "",
		"00000000": "", "0000-0000": "", "xxxxxxx": "", "123456789": "", "0123456789": "", "1234": "", "1-2-3-4-5": "", ".....": "", "INVALID": "",
		"Not Set": "", "None Specified": "", "INVALID SERIAL": "", "SerialNumber": "", "0123456789ABCDEF": "",
	} {
		if got := tellingSerial(in); got != want {
			t.Errorf("tellingSerial(%q) = %q, want %q", in, got, want)
		}
	}
}
