# AgentPkg

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/my-feature`)
3. Write tests for your changes
4. Ensure all tests pass (`pytest`)
5. Commit with clear messages
6. Push and create a Pull Request

## Code Style

- Python 3.10+ with `from __future__ import annotations`
- Pydantic v2 for data models
- Type hints on all public APIs
- Run `ruff check .` before committing

## Reporting Issues

Please use [GitHub Issues](https://github.com/fuxiangting/AgentPkg/issues) with:
- AgentPkg version (`pip show agentpkg`)
- Python version
- Minimal reproducible example
