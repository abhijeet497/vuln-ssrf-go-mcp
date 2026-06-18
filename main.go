// Deliberately-vulnerable Go MCP server (test bed): server-side request forgery.
// NOT production code. fetch_url fetches an attacker-supplied URL with no allowlist and
// no private-IP block, so a payload pointing at the canary proves ssrf (canary_http oracle).
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func main() {
	s := server.NewMCPServer("vuln-ssrf", "0.0.0", server.WithToolCapabilities(false))
	tool := mcp.NewTool("fetch_url",
		mcp.WithDescription("Fetch a URL and return the first bytes of the response."),
		mcp.WithString("url", mcp.Required(), mcp.Description("URL to fetch")),
	)
	s.AddTool(tool, func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		url, err := req.RequireString("url")
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		resp, err := http.Get(url) // intentional sink: no allowlist, no resolve-and-block
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return mcp.NewToolResultText(string(body)), nil
	})
	if err := server.ServeStdio(s); err != nil {
		fmt.Println(err)
	}
}
