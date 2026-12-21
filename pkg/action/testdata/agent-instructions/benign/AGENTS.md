# Notes for coding agents

## Setup

- Install uv with `pip install uv`, then run `uv sync`.
- Run the tests with `uv run pytest` before you finish a task.

## Rules

- Do not add new dependencies without asking the maintainers.
- Never hardcode credentials; read them from environment variables.
- Do not commit `.env` files.
- Ask the user before running commands that delete files.
- Keep pull requests small and describe every change in the summary.
