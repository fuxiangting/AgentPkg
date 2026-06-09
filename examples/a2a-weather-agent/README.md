# A2A Weather Agent Adapter Example

Demonstrates how to import an A2A (Agent-to-Agent) protocol agent into AgentPkg.

## Overview

This example shows how to:
- Define an A2A Agent Card
- Import A2A agents into AgentPkg
- Enable agent interoperability via A2A protocol

## A2A Protocol

A2A is a protocol for agent-to-agent communication, allowing agents to:
- Discover each other via Agent Cards
- Exchange tasks and results
- Maintain state across interactions

## Agent Card

The `agent-card.json` describes this agent:

```json
{
  "name": "Weather Agent",
  "version": "1.0.0",
  "description": "Provides weather information and forecasts",
  "url": "https://weather-agent.example.com",
  "skills": [
    "get_current_weather",
    "get_forecast", 
    "get_alerts"
  ]
}
```

## Importing A2A Agents

Use `agentpkg a2a-import` to add A2A agents:

```bash
# Import from Agent Card URL
agentpkg a2a-import https://weather-agent.example.com/agent-card.json

# Import from local file
agentpkg a2a-import agent-card.json

# Import with custom alias
agentpkg a2a-import agent-card.json --alias weather
```

## A2A Skills Available

After import, the agent can delegate tasks:

| Skill            | Description                          |
|------------------|--------------------------------------|
| get_current_weather | Get current conditions for location |
| get_forecast    | Get multi-day forecast               |
| get_alerts       | Get weather alerts and warnings      |

## Usage Example

```
User: "What's the weather in Tokyo?"

Agent: [delegates to Weather Agent via A2A]
       ↓
Weather Agent returns: "23°C, partly cloudy, humidity 65%"

Agent: "The current weather in Tokyo is 23°C with partly cloudy conditions."
```

## A2A Message Format

Agents communicate using JSON-RPC 2.0:

```json
{
  "jsonrpc": "2.0",
  "method": "tasks/send",
  "params": {
    "task": {
      "id": "task-123",
      "skill": "get_current_weather",
      "input": {
        "location": "Tokyo",
        "units": "celsius"
      }
    }
  }
}
```

## A2A Import Options

| Option              | Description                        |
|---------------------|------------------------------------|
| `--url`             | Agent Card URL                     |
| `--alias`           | Custom name for imported agent     |
| `--timeout`         | Request timeout (default: 30s)      |
| `--retry`           | Number of retries (default: 3)     |

## Listing Imported A2A Agents

```bash
# List all imported A2A agents
agentpkg a2a-list

# Show agent details
agentpkg a2a-list --show weather

# Remove imported agent
agentpkg a2a-remove weather
```

## Security Notes

- Verify agent identity before importing
- Use HTTPS for agent communication
- Review agent capabilities before delegation
- Set appropriate timeouts for external calls
