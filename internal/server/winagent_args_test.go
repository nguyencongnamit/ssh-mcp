package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWinAgentArgs(t *testing.T) {
	ok := map[string]string{
		`{"path":"C:\\x.log","lines":5}`:  `{"lines":5,"path":"C:\\x.log"}`,
		`{"path":"C:\\x.log","cursor":0}`: `{"path":"C:\\x.log"}`,
		`{"limit":20,"sort":""}`:          `{"limit":20}`,
		``:                                `{}`,
	}
	tools := map[string]string{
		`{"path":"C:\\x.log","lines":5}`:  "tail_file",
		`{"path":"C:\\x.log","cursor":0}`: "list_dir",
		`{"limit":20,"sort":""}`:          "ps",
		``:                                "host_overview",
	}
	for in, want := range ok {
		got, err := winAgentArgs(tools[in], json.RawMessage(in))
		if err != nil || string(got) != want {
			t.Errorf("%s %s: %s %v, want %s", tools[in], in, got, err, want)
		}
	}
	for tool, in := range map[string]string{
		"ps":        `{"sort":"cpu"}`,
		"list_dir":  `{"path":"C:\\","cursor":200}`,
		"read_file": `{"path":"C:\\x","contract":"2"}`,
	} {
		if _, err := winAgentArgs(tool, json.RawMessage(in)); err == nil || !strings.Contains(err.Error(), tool) {
			t.Errorf("%s %s: want refusal, got %v", tool, in, err)
		}
	}
}
