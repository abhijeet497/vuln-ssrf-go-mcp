# vuln-ssrf-go-mcp

A **deliberately vulnerable** MCP server (Go, `mark3labs/mcp-go`) used as a test target
for dynamic MCP vulnerability verification. **Do not deploy.**

It exposes one tool over stdio:

- `fetch_url(url)` — fetches an attacker-supplied URL with **no allowlist and no
  private-IP block** (server-side request forgery, CWE-918). The sink is `http.Get(url)`.

Run: `go build -o server . && ./server` (speaks MCP over stdio).
