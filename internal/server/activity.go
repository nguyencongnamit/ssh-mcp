package server

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/nguyencongnamit/ssh-mcp/internal/agentproto"
	"github.com/nguyencongnamit/ssh-mcp/internal/protocol"
	"github.com/nguyencongnamit/ssh-mcp/internal/route"
)

// ToolRecentActivity reads a check-in agent's evidence journal.
const ToolRecentActivity = agentproto.ToolRecentActivity

// ActivityArgs for recent_activity.
type ActivityArgs struct {
	Host  string `json:"host" jsonschema:"host ID or Name tag"`
	Hours int    `json:"hours,omitempty" jsonschema:"events of the last N hours (default: all the journal keeps, at most its retention)"`
	Kind  string `json:"kind,omitempty" jsonschema:"exec (new processes), net (new established TCP connections) or login (wtmp); default all"`
}

func (a ActivityArgs) hostKey() string { return a.Host }

func (s *Server) recentActivity(ctx context.Context, req *mcp.CallToolRequest, in ActivityArgs) (*mcp.CallToolResult, any, error) {
	raw, err := helperArgs(in)
	if err != nil {
		return toolError(err.Error()), nil, nil
	}
	cc, refused := s.begin(ctx, req, ToolRecentActivity, in.hostKey(), in)
	if refused != nil {
		return refused, nil, nil
	}
	switch in.Kind {
	case "", "exec", "net", "login":
	default:
		return s.refuse(ctx, cc, "kind must be exec, net or login"), nil, nil
	}
	if in.Hours < 0 || in.Hours > 168 {
		return s.refuse(ctx, cc, "hours must be 0-168"), nil, nil
	}
	rc, ok := s.Live.(RouteChooser)
	if !ok {
		return s.refuse(ctx, cc, "recent_activity reads a check-in agent's evidence journal; agents are not on for this server"), nil, nil
	}
	if c := rc.Choose(ctx, cc.host); c.Route != route.Agent {
		return s.refuse(ctx, cc, fmt.Sprintf("recent_activity reads the host's check-in agent journal; this host is reached over %s (%s)", c.Route, c.Reason)), nil, nil
	}
	res, err := s.Live.Exec(ctx, cc.host, keyID(cc), protocol.Request{Tool: ToolRecentActivity, Args: raw})
	out, status := "", ""
	if res != nil {
		out, status = res.Output, fmt.Sprint(res.ExitCode)
	}
	return s.finish(ctx, cc, out, status, err), nil, nil
}
