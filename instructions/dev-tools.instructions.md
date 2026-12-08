# Project-local development tools

Create the project-local Python environment and install test dependencies with:

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements-dev.txt
```

Verify the test dependency with:

```bash
.venv/bin/python -c "import yaml"
```
