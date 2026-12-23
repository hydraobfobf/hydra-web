"""Entry point: ``python -m app`` starts the server using config.toml."""

from __future__ import annotations

import uvicorn

from .config import load_config
from .main import create_app


def main() -> None:
    config = load_config()
    uvicorn.run(
        create_app(config),
        host=config.server.host,
        port=config.server.port,
        proxy_headers=False,
        access_log=True,
    )


if __name__ == "__main__":
    main()
