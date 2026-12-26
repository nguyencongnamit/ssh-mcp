package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nguyencongnamit/ssh-mcp/internal/winssm"
)

func winArgs(t *testing.T, tool, in string) (json.RawMessage, error) {
	t.Helper()
	call, err := winssm.Normalize(tool, json.RawMessage(in))
	if err != nil {
		return nil, err
	}
	return winAgentArgs(tool, json.RawMessage(in), call)
}

func TestWinAgentArgs(t *testing.T) {
	for _, c := range []struct{ tool, in, want string }{
		{"tail_file", `{"path":"C:\\x.log","lines":5}`, `{"lines":5,"path":"C:\\x.log"}`},
		{"list_dir", `{"path":"C:\\x.log","cursor":0}`, `{"path":"C:\\x.log"}`},
		{"host_overview", ``, `{}`},
		// The other tools get the document parameters, defaults filled in.
		{"ps", `{"limit":20,"sort":"start","cursor":40}`, `{"Limit":"20","Offset":"40","Sort":"start"}`},
		{"event_log", `{"channel":"Security","ids":[4624,4625]}`, `{"Channel":"Security","Contains":"","Ids":"4624,4625","MaxEvents":"100","Offset":"0","Order":"newest","Since":"","Until":""}`},
		{"listening_ports", `{}`, `{"Offset":"0","Scope":"all"}`},
		{"scheduled_tasks", `{"include_microsoft":true}`, `{"IncludeMicrosoft":"true","Offset":"0"}`},
		{"iis_overview", `{"cursor":20000}`, `{"Offset":"20000"}`},
	} {
		got, err := winArgs(t, c.tool, c.in)
		if err != nil || string(got) != c.want {
			t.Errorf("%s %s: %s %v, want %s", c.tool, c.in, got, err, c.want)
		}
	}
	for tool, in := range map[string]string{
		"list_dir":  `{"path":"C:\\","cursor":200}`,
		"list_dir2": `{"path":"C:\\","sort":"modified"}`,
	} {
		tool = strings.TrimSuffix(tool, "2")
		if _, err := winArgs(t, tool, in); err == nil || !strings.Contains(err.Error(), tool) {
			t.Errorf("%s %s: want refusal, got %v", tool, in, err)
		}
	}
}
