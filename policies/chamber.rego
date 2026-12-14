package chamber.authz

import rego.v1

# Zero-trust default: deny everything unless an explicit rule allows it.
default allow := false

# Safe MCP discovery and liveness methods are allowed for authenticated users.
allow if {
	input.method in ["initialize", "notifications/initialized", "ping", "tools/list", "resources/list"]
}

# Admins can invoke any tool.
allow if {
	input.method == "tools/call"
	input.identity.role == "admin"
}

# Engineers can invoke read/query/search/list tools (never delete/drop tools).
allow if {
	input.method == "tools/call"
	input.identity.role == "engineer"
	some prefix in ["read_", "query_", "search_", "list_"]
	startswith(input.tool, prefix)
}

# Interns / viewers are restricted to read-only public/safe tools.
allow if {
	input.method == "tools/call"
	input.identity.role == "intern"
	input.tool in ["read_weather", "read_docs"]
}
