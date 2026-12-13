"""Private-file issuance and fixed loopback HTTP commands; no credential stdout."""

import argparse
import asyncio
import json
import os
import socket
import sys

import httpx
import uvicorn

from .api import create_app
from .files import read_private, safe_path, write_private
from .keys import initialize, load_private
from .models import (
    BACKENDS,
    MAX_BODY,
    MEMBERS,
    RESOURCES,
    SCOPES,
    Configuration,
    GateError,
    correlation,
    route,
    strict_json,
)
from .tokens import issue_access


def listener(fd, expected_port=None):
    if type(fd) is not int or fd < 3:
        raise GateError("invalid_listener", 422)
    try:
        duplicate = socket.socket(fileno=os.dup(fd))
        try:
            address = duplicate.getsockname()
            if (
                duplicate.family != socket.AF_INET
                or duplicate.type != socket.SOCK_STREAM
                or address[0] != "127.0.0.1"
                or not 1 <= address[1] <= 65535
                or (expected_port is not None and address[1] != expected_port)
            ):
                raise GateError("invalid_listener", 422)
            duplicate.listen(32)
        finally:
            duplicate.close()
    except OSError as error:
        raise GateError("invalid_listener", 422) from error


async def request(configuration, service, resource, token_file):
    try:
        token = read_private(token_file, 4096).decode("ascii")
    except (ValueError, UnicodeError) as error:
        raise GateError("invalid_token_file", 422) from error
    async with httpx.AsyncClient(
        trust_env=False, follow_redirects=False, timeout=1, headers={"Accept-Encoding": "identity"}
    ) as client:
        try:
            async with asyncio.timeout(2):
                async with client.stream(
                    "GET",
                    configuration.url("gateway") + route(service, resource),
                    headers={"Authorization": "Bearer " + token},
                ) as response:
                    if response.headers.get("content-encoding", "identity") != "identity":
                        raise GateError("invalid_response", 502)
                    raw = bytearray()
                    async for chunk in response.aiter_raw():
                        if len(raw) + len(chunk) > MAX_BODY:
                            raise GateError("invalid_response", 502)
                        raw.extend(chunk)
                    value = strict_json(bytes(raw))
                    if response.status_code != 200:
                        # Never print remote arbitrary strings or response bodies on rejection.
                        return {"status": "denied", "http_status": response.status_code}
                    expected = {
                        "service",
                        "resource",
                        "tenant",
                        "subject",
                        "correlation_id",
                        "content",
                    }
                    if (
                        set(value) != expected
                        or value["service"] != service
                        or value["resource"] != resource
                        or resource not in RESOURCES
                        or value["tenant"] != RESOURCES[resource]["tenant"]
                        or type(value["subject"]) is not str
                        or MEMBERS.get(value["subject"]) != value["tenant"]
                        or not correlation(value["correlation_id"])
                        or response.headers.get("x-correlation-id") != value["correlation_id"]
                        or type(value["content"]) is not str
                        or len(value["content"].encode()) > 256
                        or token in json.dumps(value)
                    ):
                        raise GateError("invalid_response", 502)
                    return {"status": "allowed", "result": value}
        except (httpx.HTTPError, TimeoutError) as error:
            raise GateError("gateway_unavailable", 503) from error


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init")
    init.add_argument("--workspace", required=True)
    issue = commands.add_parser("issue")
    issue.add_argument("--workspace", required=True)
    issue.add_argument("--subject", choices=tuple(MEMBERS), required=True)
    issue.add_argument("--scope", choices=SCOPES, action="append", required=True)
    issue.add_argument("--output", required=True)
    for operation in ("serve", "request"):
        item = commands.add_parser(operation)
        for role in ("gateway", *BACKENDS):
            item.add_argument(f"--{role}-port", type=int, required=True)
        if operation == "serve":
            item.add_argument("--role", choices=("gateway", *BACKENDS), required=True)
            item.add_argument("--workspace", required=True)
            item.add_argument("--fd", type=int)
        else:
            item.add_argument("--service", choices=BACKENDS, required=True)
            item.add_argument("--resource", required=True)
            item.add_argument("--token-file", required=True)
    args = parser.parse_args()
    try:
        if args.command == "init":
            value = initialize(args.workspace)
        elif args.command == "issue":
            workspace = safe_path(args.workspace, directory=True)
            token = issue_access(
                load_private(workspace, "access"), args.subject, MEMBERS[args.subject], args.scope
            )
            value = {
                "status": "issued",
                "token_fingerprint": write_private(args.output, token.encode()),
            }
        else:
            configuration = Configuration(args.gateway_port, args.documents_port, args.metrics_port)
            if args.command == "serve":
                if args.fd is not None:
                    listener(args.fd, getattr(configuration, args.role + "_port"))
                app = create_app(args.workspace, args.role, configuration)
                uvicorn.run(
                    app,
                    host="127.0.0.1",
                    port=getattr(configuration, args.role + "_port"),
                    fd=args.fd,
                    loop="asyncio",
                    http="h11",
                    ws="none",
                    workers=1,
                    limit_concurrency=16,
                    backlog=32,
                    timeout_keep_alive=2,
                    timeout_graceful_shutdown=3,
                    access_log=False,
                    proxy_headers=False,
                    log_level="error",
                )
                return 0
            value = asyncio.run(
                request(configuration, args.service, args.resource, args.token_file)
            )
        print(json.dumps(value, sort_keys=True), flush=True)
        return 1 if value.get("status") == "denied" else 0
    except (GateError, ValueError, OSError) as error:
        print(
            json.dumps({"status": "failed", "error": getattr(error, "code", "invalid_request")}),
            flush=True,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
