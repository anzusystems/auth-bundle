<?php

declare(strict_types=1);

namespace AnzuSystems\AuthBundle\Security;

final class McpPermission
{
    public const string MCP_CONNECT = 'auth_mcp_connect';
    public const string MCP_CONNECT_WITH_WRITE_TOOLS = 'auth_mcp_connectWithWriteTools';
    public const string MCP_MANAGE_CONNECTIONS = 'auth_mcp_manageConnections';
}
