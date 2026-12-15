"""The MCP server singleton."""

import json

from mcp.server.mcpserver import MCPServer, Context  # noqa: F401  (Context re-exported)

from .dispatch import error_result


def unknown_arguments(arguments, properties):
    unknown = sorted(arguments.keys() - properties.keys())
    if unknown:
        return (
            f"unknown argument(s): {', '.join(unknown)}; "
            f"accepted: {', '.join(sorted(properties))}"
        )
    return None


class BridgeServer(MCPServer):
    def add_tool(self, fn, name=None, **kwargs):
        super().add_tool(fn, name=name, **kwargs)
        tool = self._tool_manager.get_tool(name or fn.__name__)
        tool.parameters["additionalProperties"] = False

    async def call_tool(self, name, arguments, context=None):
        tool = self._tool_manager.get_tool(name)
        if tool is not None:
            declared = tool.parameters.get("properties", {})
            error = unknown_arguments(arguments, declared)
            if error:
                return error_result(json.dumps({"error": error}))
        return await super().call_tool(name, arguments, context)


# The MCP server singleton. All static and dynamically registered tools attach
# to this object.
mcp = BridgeServer("ghidra-mcp")
