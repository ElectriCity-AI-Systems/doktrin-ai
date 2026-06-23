from __future__ import annotations

from modules.executor_socket import ExecutorSocketServer
from app import privileged_executor


if __name__ == "__main__":
    server = ExecutorSocketServer(privileged_executor)
    server.serve_forever()
